package tpmsim

import (
	"sort"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

type algProperty struct {
	Alg  tpm2.TPMAlgID
	Attr uint32
}

var algTable = []algProperty{
	{tpm2.TPMAlgRSA, 0x00000009},
	{tpm2.TPMAlgSHA1, 0x00000004},
	{tpm2.TPMAlgHMAC, 0x00000104},
	{tpm2.TPMAlgAES, 0x00000002},
	{tpm2.TPMAlgMGF1, 0x00000404},
	{tpm2.TPMAlgKeyedHash, 0x0000030c},
	{tpm2.TPMAlgXOR, 0x00000006},
	{tpm2.TPMAlgSHA256, 0x00000004},
	{tpm2.TPMAlgSHA384, 0x00000004},
	{tpm2.TPMAlgSHA512, 0x00000004},
	{tpm2.TPMAlgRSASSA, 0x00000101},
	{tpm2.TPMAlgRSAES, 0x00000201},
	{tpm2.TPMAlgRSAPSS, 0x00000101},
	{tpm2.TPMAlgOAEP, 0x00000201},
	{tpm2.TPMAlgECDSA, 0x00000501},
	{tpm2.TPMAlgECDH, 0x00000401},
	{tpm2.TPMAlgECDAA, 0x00000101},
	{tpm2.TPMAlgECSchnorr, 0x00000101},
	{tpm2.TPMAlgKDF1SP80056A, 0x00000404},
	{tpm2.TPMAlgKDF1SP800108, 0x00000404},
	{tpm2.TPMAlgECC, 0x00000009},
	{tpm2.TPMAlgSymCipher, 0x00000008},
	{tpm2.TPMAlgCMAC, 0x00000102},
	{tpm2.TPMAlgCTR, 0x00000202},
	{tpm2.TPMAlgOFB, 0x00000202},
	{tpm2.TPMAlgCBC, 0x00000202},
	{tpm2.TPMAlgCFB, 0x00000202},
	{tpm2.TPMAlgECB, 0x00000202},

	{mlkem768.Algorithm, 0x00000009},
	{mldsa65.Algorithm, 0x00000109},
}

var platformCurves = [...]tpm2.TPMECCCurve{tpm2.TPMECCNistP256, tpm2.TPMECCNistP384, tpm2.TPMECCNistP521}

type tpmProperty struct {
	ID    uint32
	Value uint32
}

// Reserve four bytes each for the capability selector and list count.
const maxCapHandles = (1024 - 4 - 4) / 4

// Keep permanent handles in ascending order for pagination.
var permanentHandles = []tpm2.TPMHandle{
	tpm2.TPMRHOwner,
	tpm2.TPMRHNull,
	tpm2.TPMRSPW,
	tpm2.TPMRHLockout,
	tpm2.TPMRHEndorsement,
	tpm2.TPMRHPlatform,
	tpm2.TPMRHPlatformNV,
}

// The default profile retains its original algorithm list. The platform
// profile describes the primitives used by its key and session workflows.
func (s *TPM) implementsAlgorithm(id tpm2.TPMAlgID) bool {
	for _, a := range algTable {
		if a.Alg == id {
			return s.algorithmEnabled(id)
		}
	}
	return false
}

func (s *TPM) algorithmEnabled(id tpm2.TPMAlgID) bool {
	if id == mldsa65.Algorithm {
		return s.profile.families.mldsa
	}
	if id == mlkem768.Algorithm {
		return s.profile.families.mlkem
	}
	return !s.profile.platform || platformAlgorithm(id)
}

func platformAlgorithm(id tpm2.TPMAlgID) bool {
	switch id {
	case tpm2.TPMAlgKeyedHash, tpm2.TPMAlgRSA, tpm2.TPMAlgECC, tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512,
		tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA, tpm2.TPMAlgOAEP, tpm2.TPMAlgECDH, tpm2.TPMAlgMGF1,
		tpm2.TPMAlgAES, tpm2.TPMAlgCFB, tpm2.TPMAlgHMAC, tpm2.TPMAlgKDF1SP80056A, tpm2.TPMAlgKDF1SP800108:
		return true
	}
	return false
}

func (s *TPM) capability(cap tpm2.TPMCap, property, count uint32) (data []byte, more bool, err error) {
	switch cap {
	case tpm2.TPMCapCommands:
		data, more := commandPage(s.derived.commandList, property, count)
		return data, more, nil

	case tpm2.TPMCapAuditCommands:
		if !s.profile.platform {
			return []byte{0, 0, 0, 0}, false, nil
		}
		data, more := s.device.commandAudit.page(property, count)
		return data, more, nil

	case tpm2.TPMCapAlgs:
		var w wire.Writer
		var list []algProperty
		for _, a := range algTable {
			if uint32(a.Alg) >= property && s.algorithmEnabled(a.Alg) {
				list = append(list, a)
			}
		}
		if uint32(len(list)) > count {
			list, more = list[:count], true
		}
		w.U32(uint32(len(list)))
		for _, a := range list {
			w.U16(uint16(a.Alg))
			w.U32(a.Attr)
		}
		return w.Bytes(), more, nil

	case tpm2.TPMCapECCCurves:
		var curves []tpm2.TPMECCCurve
		if s.profile.platform {
			for _, id := range platformCurves {
				if uint32(id) >= property {
					curves = append(curves, id)
				}
			}
		}
		if uint32(len(curves)) > count {
			curves, more = curves[:count], true
		}
		var w wire.Writer
		w.U32(uint32(len(curves)))
		for _, id := range curves {
			w.U16(uint16(id))
		}
		return w.Bytes(), more, nil

	case tpm2.TPMCapPCRs:
		var w wire.Writer
		w.U32(uint32(len(s.startup.pcr.banks)))
		for _, b := range s.startup.pcr.banks {
			mask := make(pcrMask, (pcrCount+7)/8)
			for i := 0; i < pcrCount; i++ {
				mask.set(i)
			}
			w.U16(uint16(b.Alg))
			w.U8(uint8(len(mask)))
			w.Raw(mask)
		}
		return w.Bytes(), false, nil

	case tpm2.TPMCapPCRProperties:
		if s.profile.platform {
			return s.profile.pcrAuthProperties(property, count)
		}
		return []byte{0, 0, 0, 0}, false, nil

	case tpm2.TPMCapAuthPolicies:
		if s.profile.policyExtensions {
			return s.authPolicyProperties(property, count)
		}
		return []byte{0, 0, 0, 0}, false, nil

	case tpm2.TPMCapTPMProperties:
		var w wire.Writer
		var list []tpmProperty
		for _, p := range s.tpmProperties() {
			if p.ID >= property && propertyRange(p.ID) == propertyRange(property) {
				list = append(list, p)
			}
		}
		if uint32(len(list)) > count {
			list, more = list[:count], true
		}
		w.U32(uint32(len(list)))
		for _, p := range list {
			w.U32(p.ID)
			w.U32(p.Value)
		}
		return w.Bytes(), more, nil

	case tpm2.TPMCapHandles:
		handles, more, err := s.capabilityHandles(property, count)
		if err != nil {
			return nil, false, err
		}
		var w wire.Writer
		w.U32(uint32(len(handles)))
		for _, h := range handles {
			w.U32(uint32(h))
		}
		return w.Bytes(), more, nil

	default:
		var w wire.Writer
		w.U32(0)
		return w.Bytes(), false, nil
	}
}

// capabilityHandles interprets the high byte of property as the namespace and
// the full handle as an inclusive lower bound. MoreData requires at least one
// eligible handle beyond this page.
func (s *TPM) capabilityHandles(property, count uint32) ([]tpm2.TPMHandle, bool, error) {
	if count > maxCapHandles {
		count = maxCapHandles
	}
	var eligible []tpm2.TPMHandle
	switch tpm2.TPMHT(property >> 24) {
	case tpm2.TPMHTPCR:
		for i := property & 0x00FFFFFF; i < pcrCount; i++ {
			eligible = append(eligible, tpm2.TPMHandle(i))
		}
	case tpm2.TPMHTPermanent:
		start := property
		if start < uint32(tpm2.TPMRHOwner) {
			start = uint32(tpm2.TPMRHOwner)
		}
		for _, h := range permanentHandles {
			if uint32(h) >= start {
				eligible = append(eligible, h)
			}
		}
	case tpm2.TPMHTTransient:
		start := property
		if start < 0x80000000 {
			start = 0x80000000
		}
		for slot := start - 0x80000000; slot < uint32(s.cfg.maxObjects); slot++ {
			h := tpm2.TPMHandle(0x80000000 + slot)
			if s.startup.objects.lookup(h) != nil {
				eligible = append(eligible, h)
			}
		}
	case tpm2.TPMHTPersistent:
		if !s.profile.platform {
			return nil, false, wire.ParamError(tpm2.TPMRCHandle, 2)
		}
		for h, o := range s.device.persistent {
			if uint32(h) >= property && s.startup.hier.enabled(o.Hierarchy) {
				eligible = append(eligible, h)
			}
		}
		sort.Slice(eligible, func(i, j int) bool { return eligible[i] < eligible[j] })
	case tpm2.TPMHTNVIndex:
		// Part 3 §30.2. Include defined indices even when their
		// hierarchy is disabled.
		for n := range s.device.nv.all() {
			if uint32(n.Index) >= property {
				eligible = append(eligible, n.Index)
			}
		}
		sort.Slice(eligible, func(i, j int) bool { return eligible[i] < eligible[j] })
	case tpm2.TPMHTHMACSession, tpm2.TPMHTPolicySession:
		// The property selects loaded (02) or saved (03) slots. Loaded
		// handles retain their HMAC/policy type. Sort by slot, since the
		// next page continues at the low 24 bits of the last result + 1.
		const policyFirst = uint32(0x03000000)
		if s.profile.platform && property >= policyFirst {
			for h := range s.startup.contexts.saved {
				if uint32(h&0xffffff) >= property&0xffffff {
					eligible = append(eligible, h&0xffffff|0x02000000)
				}
			}
		} else if s.profile.platform || property >= policyFirst {
			start := property & 0x00ffffff
			for sess := range s.startup.sessions.all() {
				h := sess.Handle
				if uint32(h&0xffffff) >= start {
					eligible = append(eligible, h)
				}
			}
		}
		sort.Slice(eligible, func(i, j int) bool { return eligible[i]&0xffffff < eligible[j]&0xffffff })
	default:
		return nil, false, wire.ParamError(tpm2.TPMRCHandle, 2)
	}
	more := uint32(len(eligible)) > count
	if more {
		eligible = eligible[:count]
	}
	return eligible, more, nil
}

// tpmProperties returns the TPM_PT properties in ascending order.
func (s *TPM) tpmProperties() []tpmProperty {
	vendor1, vendor2, vendor3, vendor4 := modelWords(s.cfg.vendor.Model)
	limits := s.device.daConfig.limits()
	props := []tpmProperty{
		{0x100, 0x322e3000}, // TPM_PT_FAMILY_INDICATOR "2.0"
		{0x101, 0},          // TPM_PT_LEVEL
		{0x102, s.cfg.vendor.SpecRevision},
		{0x103, 0x51}, // TPM_PT_DAY_OF_YEAR
		{0x104, 0x7e3},
		{0x105, manufacturerWord(s.cfg.vendor.Manufacturer)},
		{0x106, vendor1},
		{0x107, vendor2},
		{0x108, vendor3},
		{0x109, vendor4},
		{0x10a, 1},
		{0x10b, uint32(s.cfg.vendor.FirmwareVersion >> 32)},
		{0x10c, uint32(s.cfg.vendor.FirmwareVersion)},
		{0x10d, maxInputBuffer}, // TPM_PT_INPUT_BUFFER
		{0x10e, 3},
		{0x10f, 2},
		{0x110, 3},
		{0x111, 64},
		{0x112, pcrCount}, // TPM_PT_PCR_COUNT
		{0x113, 3},
		{0x114, 0xff},
		{0x116, 0},
		{0x117, uint32(s.profile.nvIndexMax)}, // TPM_PT_NV_INDEX_MAX
		{0x118, 6},
		{0x119, 4096},
		{0x11a, 0x0d},
		{0x11b, 6},
		{0x11c, 0x100},
		{0x11d, 0xff},
		{0x11e, uint32(s.profile.frames.command)},
		{0x11f, uint32(s.profile.frames.response)},
		{0x120, 64},
		{0x121, 0x560},
		{0x122, 0x19c},
		{0x123, 0x322e3000},
		{0x124, 0},
		{0x125, s.cfg.vendor.SpecRevision},
		{0x126, 0x51},
		{0x127, 0x7e3},
		{0x128, 0x80},
		{uint32(tpm2.TPMPTTotalCommands), uint32(len(s.derived.commandList))},
		{uint32(tpm2.TPMPTLibraryCommands), uint32(len(s.derived.commandList))},
		{uint32(tpm2.TPMPTVendorCommands), 0},
		{0x12c, uint32(s.profile.nvBufferMax)}, // TPM_PT_NV_BUFFER_MAX
		{0x12d, 1},
		{0x12e, 1024},
	}
	if sets := s.profile.families.parameterSets(); sets != 0 {
		props = append(props, tpmProperty{0x131, sets})
	}
	props = append(props, []tpmProperty{
		{0x200, 1},
		{0x201, 0},
		{0x202, 0},
		{0x203, uint32(s.startup.objects.count())},
		{0x204, uint32(s.cfg.maxObjects)},
		{0x205, uint32(s.startup.sessions.count())},
		{0x206, uint32(s.cfg.maxSessions)},
		{0x207, uint32(s.cfg.maxObjects)},
		{0x208, 0},
		{0x209, 0},
		{0x20a, 0},
		{0x20b, 0},
		{0x20c, 0},
		{0x20d, 0},
		{0x20e, uint32(s.device.da.LockoutCounter)},
		{0x20f, uint32(limits.tries)},             // TPM_PT_MAX_AUTH_FAIL
		{0x210, uint32(limits.intervalMS / 1000)}, // TPM_PT_LOCKOUT_INTERVAL, seconds
		{0x211, uint32(limits.recoveryMS / 1000)}, // TPM_PT_LOCKOUT_RECOVERY, seconds
		{0x212, 0},
		{0x213, uint32(s.device.commandAudit.Counter >> 32)}, // TPM_PT_AUDIT_COUNTER_0
		{0x214, uint32(s.device.commandAudit.Counter)},       // TPM_PT_AUDIT_COUNTER_1
	}...)
	if s.profile.platform {
		s.platformProperties(props)
	}
	return props
}

// propertyRange reports which TPM_PT range a property belongs to: the fixed
// range (0x100) or the variable range (0x200).
func propertyRange(id uint32) uint32 { return id & 0xf00 }

// manufacturerWord packs a 4-character manufacturer into its TPM_PT value.
func manufacturerWord(s string) uint32 {
	b := []byte(s)
	for len(b) < 4 {
		b = append(b, 0)
	}
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// modelWords packs up to 16 model bytes into TPM_PT_VENDOR_STRING_1..4.
func modelWords(s string) (uint32, uint32, uint32, uint32) {
	b := make([]byte, 16)
	copy(b, []byte(s))
	w := func(i int) uint32 {
		return uint32(b[i*4])<<24 | uint32(b[i*4+1])<<16 | uint32(b[i*4+2])<<8 | uint32(b[i*4+3])
	}
	return w(0), w(1), w(2), w(3)
}

// TPMA_PERMANENT bit masks from Part 2 §8.6, Table 40. Bits 3–7 are reserved.
const (
	permanentOwnerAuthSet       = 1 << 0
	permanentEndorsementAuthSet = 1 << 1
	permanentLockoutAuthSet     = 1 << 2
	permanentDisableClear       = 1 << 8
	permanentInLockout          = 1 << 9
)

// Platform resources distinguish active sessions from loaded sessions.
// Persistent handles have their own capacity and consume no transient slot.
func (s *TPM) platformProperties(props []tpmProperty) {
	loaded := s.startup.sessions.count()
	active := loaded + len(s.startup.contexts.saved)
	persistent := len(s.device.persistent)
	for i, p := range props {
		var n int
		switch tpm2.TPMPT(p.ID) {
		case tpm2.TPMPTDayofYear, tpm2.TPMPTYear:
			if s.profile.defaultRevision != 185 || s.cfg.vendor.SpecRevision != 185 {
				continue
			}
			// In v185 these report the errata level and zero. This profile
			// implements selected v185 operations, without claiming an errata level.
			n = 0
		case tpm2.TPMPTPermanent:
			if len(s.device.hier.OwnerAuth) > 0 {
				n |= permanentOwnerAuthSet
			}
			if len(s.device.hier.EndorsementAuth) > 0 {
				n |= permanentEndorsementAuthSet
			}
			if len(s.device.hier.LockoutAuth) > 0 {
				n |= permanentLockoutAuthSet
			}
			if s.device.hier.clearDisabled() {
				n |= permanentDisableClear
			}
			if s.device.da.InLockout {
				n |= permanentInLockout
			}
		case tpm2.TPMPTStartupClear:
			for bit, h := range []tpm2.TPMHandle{tpm2.TPMRHPlatform, tpm2.TPMRHOwner, tpm2.TPMRHEndorsement, tpm2.TPMRHPlatformNV} {
				if s.startup.hier.enabled(h) {
					n |= 1 << bit
				}
			}
		case tpm2.TPMPTLockoutCounter:
			n = s.device.da.FailureCount
		case tpm2.TPMPTMaxObjectContext, tpm2.TPMPTMaxSessionContext:
			n = s.profile.frames.context()
		case tpm2.TPMPTContextGapMax:
			n = contextGapMax
		case tpm2.TPMPTHRNVIndex:
			// Defined indices are counted once, whether written or not.
			n = s.device.nv.count()
		case tpm2.TPMPTNVCounters:
			n = s.device.nv.counterCount()
		case tpm2.TPMPTHRLoaded:
			n = loaded
		case tpm2.TPMPTHRLoadedAvail:
			n = s.cfg.maxSessions - loaded
		case tpm2.TPMPTHRActive:
			n = active
		case tpm2.TPMPTHRActiveAvail:
			n = policySessionHandleLimit - active
		case tpm2.TPMPTHRTransientAvail:
			n = s.cfg.maxObjects - s.startup.objects.count()
		case tpm2.TPMPTHRPersistent:
			n = persistent
		case tpm2.TPMPTHRPersistentAvail:
			n = maxPersistentObjects - persistent
		default:
			continue
		}
		props[i].Value = uint32(n)
	}
}

// A tagged policy is a permanent handle followed by a TPMT_HA. A hierarchy
// without a policy still has an entry, with a NULL algorithm and no digest.
func (s *TPM) authPolicyProperties(property, count uint32) ([]byte, bool, error) {
	h := &s.device.hier
	policies := []struct {
		handle tpm2.TPMHandle
		hash   tpm2.TPMAlgID
		digest []byte
	}{
		{tpm2.TPMRHOwner, h.OwnerPolicyAlg, h.OwnerPolicy},
		{tpm2.TPMRHLockout, h.LockoutPolicyAlg, h.LockoutPolicy},
		{tpm2.TPMRHEndorsement, h.EndorsementPolicyAlg, h.EndorsementPolicy},
		{tpm2.TPMRHPlatform, s.startup.hier.PlatformPolicyAlg, s.startup.hier.PlatformPolicy},
	}
	for len(policies) > 0 && uint32(policies[0].handle) < property {
		policies = policies[1:]
	}
	n := min(count, uint32(len(policies)))
	var out wire.Writer
	out.U32(n)
	for _, entry := range policies[:n] {
		out.U32(uint32(entry.handle))
		if len(entry.digest) == 0 {
			entry.hash = tpm2.TPMAlgNull
		}
		out.U16(uint16(entry.hash))
		out.Raw(entry.digest)
	}
	return out.Bytes(), int(n) < len(policies), nil
}
