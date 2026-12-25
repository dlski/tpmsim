package tpmsim

import (
	"encoding/binary"
	"iter"
	"maps"
	"sort"

	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// ErrInspectDisabled reports that Snapshot was called on a TPM opened without
// observation. It is the same sentinel as inspect.ErrDisabled.
var ErrInspectDisabled = inspect.ErrDisabled

// assignLifetime returns a fresh per-instance observation lifetime ID, or 0
// without advancing the counter when observation is disabled.
func (o *observationState) assignLifetime() uint64 {
	if !o.enabled {
		return 0
	}
	o.nextLifetime++
	return o.nextLifetime
}

// Snapshot returns a detached, secret-free projection of the TPM. Observation
// must have been enabled when the TPM was opened; otherwise it returns
// inspect.ErrDisabled. Snapshot never advances the clock, draws randomness,
// uses State(), encodes an image or invokes callbacks. After Close it returns
// the last state with Instance.Closed set.
func (s *TPM) Snapshot() (inspect.Snapshot, error) {
	snap, _, err := s.Capture(0)
	return snap, err
}

// Capture returns state and the most recent records at one command boundary.
// A nonpositive recent requests only state. With observation but no trace,
// Page.Enabled is false. Use TraceAfter for forward paging within this Stream.
func (s *TPM) Capture(recent int) (inspect.Snapshot, inspect.Page, error) {
	s.mu.Lock()
	if !s.obs.enabled {
		s.mu.Unlock()
		return inspect.Snapshot{}, inspect.Page{}, inspect.ErrDisabled
	}
	snap := s.snapshotLocked()
	var page inspect.Page
	var records []traceRecord
	if recent > 0 && s.obs.ring.Enabled() {
		var after uint64
		if uint64(recent) < s.obs.ring.Latest() {
			after = s.obs.ring.Latest() - uint64(recent)
		}
		page, records = s.obs.tracePageLocked(after, recent, s.life.closed)
	}
	s.mu.Unlock()
	sortSnapshot(&snap)
	return snap, projectPage(page, records), nil
}

// snapshotLocked copies only explicitly projected fields under s.mu. It must
// not sort, format or call back into the device.
func (s *TPM) snapshotLocked() inspect.Snapshot {
	var snap inspect.Snapshot

	snap.Instance = inspect.Instance{
		Closed: s.life.closed,
		Profile: inspect.Profile{
			PlatformCommands:       s.profile.platform,
			NVBufferMax:            s.profile.nvBufferMax,
			NVReadOffsetRangeError: s.profile.nvReadOffsetRangeError,

			DigestCommands:   s.profile.digestCommands,
			PolicyExtensions: s.profile.policyExtensions,
			PCRAuthMask:      s.profile.pcrAuthMask,
			MLKEM:            s.profile.families.mlkem,
			MLDSA:            s.profile.families.mldsa,
		},
		Limits: inspect.Limits{
			NVBufferMax:     s.profile.nvBufferMax,
			NVIndexMax:      s.profile.nvIndexMax,
			MaxObjects:      s.cfg.maxObjects,
			MaxSessions:     s.cfg.maxSessions,
			MaxCommandSize:  s.profile.frames.command,
			MaxResponseSize: s.profile.frames.response,
			PCRCount:        pcrCount,
		},
		Algorithms: make([]inspect.Algorithm, 0, len(algTable)),
	}
	if s.profile.platform {
		snap.Instance.Limits.MaxContextSize = s.profile.frames.context()
	}
	for _, a := range algTable {
		if !s.algorithmEnabled(a.Alg) {
			continue
		}
		snap.Instance.Algorithms = append(snap.Instance.Algorithms, inspect.Algorithm{
			Alg: uint16(a.Alg), Attributes: a.Attr,
		})
	}
	for _, b := range s.startup.pcr.banks {
		snap.Instance.Limits.PCRBanks = append(snap.Instance.Limits.PCRBanks, uint16(b.Alg))
	}

	da := s.device.da
	limits := s.device.daConfig.limits()
	snap.Persistent = inspect.Persistent{
		ClearDisabled: s.device.hier.clearDisabled(),
		Vendor: inspect.Vendor{
			Manufacturer:    s.cfg.vendor.Manufacturer,
			Model:           s.cfg.vendor.Model,
			FirmwareVersion: s.cfg.vendor.FirmwareVersion,
			SpecRevision:    s.cfg.vendor.SpecRevision,
		},
		ClockMS:      s.device.clockMS,
		ResetCount:   s.device.resetCount,
		RestartCount: s.device.restartCnt,
		Safe:         s.life.safe,
		Shutdown:     uint8(s.life.shutdown),
		Lockout: inspect.Lockout{
			MaxTries: limits.tries, IntervalMS: limits.intervalMS, RecoveryMS: limits.recoveryMS,
			RecoveryDisabled: da.RecoveryDisabled, RecoveryRemainingMS: da.RecoveryRemaining,
			FailureCount:     da.FailureCount,
			LockoutCounterMS: da.LockoutCounter,
			LockoutTimerMS:   da.LockoutTimer,
			InLockout:        da.InLockout,
		},
		EKs: make([]inspect.EK, 0, len(s.cfg.ekAlgs)),
	}
	nvTotal := s.device.nv.count()
	snap.Persistent.NV = make([]inspect.NV, 0, nvTotal)
	for _, alg := range s.cfg.ekAlgs {
		e := s.device.eks[alg]
		if e == nil {
			continue
		}
		snap.Persistent.EKs = append(snap.Persistent.EKs, inspect.EK{
			Alg:     inspect.EKAlg(alg),
			NVIndex: uint32(e.Index),
			Name:    inspectBytes(e.Name),
			Public:  inspectPublic(e.Area, nil),
		})
	}
	for n := range s.device.nv.all() {
		raw := tpm2.Marshal(*n.Public)
		var attrs uint32
		if len(raw) >= 10 {
			attrs = binary.BigEndian.Uint32(raw[6:10])
		}
		snap.Persistent.NV = append(snap.Persistent.NV, inspect.NV{
			ProvisionedEK: n.origin == nvProvisionedEK,
			Index:         uint32(n.Index),
			Kind:          uint8(n.Public.Attributes.NT),
			ReadLocked:    n.Public.Attributes.ReadLocked,
			WriteLocked:   n.Public.Attributes.WriteLocked,
			Name:          inspectBytes(nvName(n)),
			NameAlg:       uint16(n.Public.NameAlg),
			Size:          n.Public.DataSize,
			Attributes:    attrs,
			Written:       n.Written,
			AuthPolicy:    inspectBytes(n.Public.AuthPolicy.Buffer),
			Raw:           inspectBytes(raw),
		})
	}

	snap.Persistent.PCRPolicyHash = uint16(s.device.pcrPolicy.Hash)
	snap.Persistent.PCRPolicy = inspectBytes(s.device.pcrPolicy.Digest)
	snap.Startup.Objects = inspectObjects(s.startup.objects.all(), s.startup.objects.count())
	snap.Persistent.Objects = inspectObjects(maps.Values(s.device.persistent), len(s.device.persistent))
	snap.Startup.Sessions = make([]inspect.Session, 0, s.startup.sessions.count())
	for sess := range s.startup.sessions.all() {
		snap.Startup.Sessions = append(snap.Startup.Sessions, inspect.Session{
			Lifetime: sess.Lifetime,
			Handle:   uint32(sess.Handle),
			Type:     uint16(sess.Type),
			Hash:     uint16(sess.Hash),
			Auditing: sess.Audit.Active, ExclusiveAudit: sess.Audit.Active && s.startup.exclusiveAudit == auditSessionKey(sess),
			RequiresPassword: sess.Assertions.Password, RequiresAuthValue: sess.Assertions.AuthValue,
			HasParameterHash: len(sess.Assertions.ParameterHash) > 0, HasNameHash: len(sess.Assertions.NameHash) > 0, HasTemplateHash: len(sess.Assertions.TemplateHash) > 0,
			RequiresPhysicalPresence: sess.Assertions.PPRequired,
			Locality:                 sess.Assertions.Locality, ChecksNVWritten: sess.Assertions.NVWritten, NVWritten: sess.Assertions.NVWrittenState,
			PolicyDigest: inspectBytes(sess.Digest), CommandCode: uint32(sess.Command), PCRCounter: sess.PCRCounter, HasCPHash: len(sess.CPHash) > 0, HasDeadline: sess.deadlineMS != 0, SymmetricBits: sess.AESBits, Bound: len(sess.BindName) > 0,
		})
	}
	for h, saved := range s.startup.contexts.saved {
		snap.Startup.SavedSessions = append(snap.Startup.SavedSessions, inspect.SavedSession{Handle: uint32(h), Sequence: saved.sequence, Lifetime: saved.lifetime})
	}
	snap.Startup.PCRs = make([]inspect.PCR, 0, len(s.startup.pcr.banks)*pcrCount)
	for _, b := range s.startup.pcr.banks {
		for i := 0; i < pcrCount; i++ {
			snap.Startup.PCRs = append(snap.Startup.PCRs, inspect.PCR{
				Bank: uint16(b.Alg), Index: i, Value: inspectBytes(b.Values[i]),
			})
		}
	}
	snap.Startup.Started = s.startup.started
	snap.Startup.OwnerEnabled = s.startup.hier.enabled(tpm2.TPMRHOwner)
	snap.Startup.EndorsementEnabled = s.startup.hier.enabled(tpm2.TPMRHEndorsement)
	snap.Startup.PlatformEnabled = s.startup.hier.enabled(tpm2.TPMRHPlatform)
	snap.Startup.PlatformNVEnabled = s.startup.hier.enabled(tpm2.TPMRHPlatformNV)
	snap.Startup.PCRUpdateCounter = s.startup.pcr.generation()

	snap.Observation = inspect.Observation{
		Stream: s.obs.stream, Enabled: s.obs.enabled,
		LastLifetime: s.obs.nextLifetime,
		Cursor:       s.obs.ring.Latest(),

		Trace: inspect.TraceStatus{
			Enabled:      s.obs.ring.Enabled(),
			Capacity:     s.obs.ring.Capacity(),
			Retained:     s.obs.ring.Retained(),
			OldestCursor: s.obs.ring.Oldest(),
			LatestCursor: s.obs.ring.Latest(),
		},
	}
	return snap
}

// inspectPublic projects a TPMT_PUBLIC into its detached public form. raw is
// copied and parsed only for public fields; no private material is involved.
func inspectPublic(raw []byte, pub *tpm2.TPMTPublic) inspect.Public {
	out := inspect.Public{Raw: inspectBytes(raw)}
	if len(raw) >= 8 {
		out.Type = binary.BigEndian.Uint16(raw[0:2])
		out.NameAlg = binary.BigEndian.Uint16(raw[2:4])
		out.Attributes = binary.BigEndian.Uint32(raw[4:8])
	}
	if pub == nil || pub.Type == mlkem768.Algorithm || pub.Type == mldsa65.Algorithm {
		area, err := decodePublic(raw)
		if err != nil {
			return out
		}
		pub = area.header
		if area.isDSA() {
			out.AuthPolicy = inspectBytes(pub.AuthPolicy.Buffer)
			out.PublicKeyBytes = len(area.dsa.Unique)
			out.Scheme = uint16(mldsa65.Algorithm)
			out.Symmetric = uint16(tpm2.TPMAlgNull)
			return out
		}
		if area.isKEM() {
			p := area.kem
			out.PublicKeyBytes = len(p.Unique)
			out.AuthPolicy = inspectBytes(p.AuthPolicy)
			out.Scheme = uint16(tpm2.TPMAlgNull)
			out.Symmetric = uint16(tpm2.TPMAlgNull)
			if p.SymmetricBits != 0 {
				out.Symmetric = uint16(tpm2.TPMAlgAES)
			}
			return out
		}
	}
	out.Type = uint16(pub.Type)
	out.NameAlg = uint16(pub.NameAlg)
	out.AuthPolicy = inspectBytes(pub.AuthPolicy.Buffer)
	scheme, hash, sym := asymScheme(pub)
	out.Scheme = uint16(scheme)
	out.SchemeHash = uint16(hash)
	out.Symmetric = uint16(sym)
	return out
}

func inspectBytes(b []byte) []byte {
	if b == nil {
		return nil
	}
	return append([]byte(nil), b...)
}

// sortSnapshot requires a detached snapshot. Sort outside the device lock.
func sortSnapshot(snap *inspect.Snapshot) {
	saved := snap.Startup.SavedSessions
	sort.Slice(saved, func(i, j int) bool { return saved[i].Sequence < saved[j].Sequence })
	sort.Slice(snap.Persistent.NV, func(i, j int) bool {
		return snap.Persistent.NV[i].Index < snap.Persistent.NV[j].Index
	})
	sort.Slice(snap.Persistent.Objects, func(i, j int) bool { return snap.Persistent.Objects[i].Handle < snap.Persistent.Objects[j].Handle })
	sort.Slice(snap.Startup.Objects, func(i, j int) bool {
		if snap.Startup.Objects[i].Handle != snap.Startup.Objects[j].Handle {
			return snap.Startup.Objects[i].Handle < snap.Startup.Objects[j].Handle
		}
		return snap.Startup.Objects[i].Lifetime < snap.Startup.Objects[j].Lifetime
	})
	sort.Slice(snap.Startup.Sessions, func(i, j int) bool {
		if snap.Startup.Sessions[i].Handle != snap.Startup.Sessions[j].Handle {
			return snap.Startup.Sessions[i].Handle < snap.Startup.Sessions[j].Handle
		}
		return snap.Startup.Sessions[i].Lifetime < snap.Startup.Sessions[j].Lifetime
	})
}

func inspectObjects(objects iter.Seq[*object], count int) []inspect.Object {
	out := make([]inspect.Object, 0, count)
	for o := range objects {
		var seq uint16
		if o.sequence != nil {
			seq = uint16(o.sequence.alg)
		}
		out = append(out, inspect.Object{
			SequenceAlg: seq, External: o.external,
			Lifetime: o.Lifetime,
			Handle:   uint32(o.Handle),
			Name:     inspectBytes(o.Name), QualifiedName: inspectBytes(o.QualifiedName),
			Public:         inspectPublic(o.Area, o.Public),
			Parent:         uint32(o.Parent),
			ParentLifetime: o.ParentLifetime,
			Hierarchy:      uint32(o.Hierarchy),
		})
	}
	return out
}
