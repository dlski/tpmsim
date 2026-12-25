package tpmsim

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"fmt"

	stateimage "github.com/dlski/tpmsim/tpmsim/internal/image"
	"github.com/google/go-tpm/tpm2"
)

// Version 2 is the oldest supported image. Keep the lowest version that can
// represent all persistent state so compatible readers can still open it.
// Persistent handles and NV counter state require at least version 3.
const stateVersion = 2
const persistentImageVersion = 3

// Version 4 adds hierarchy state, PCR allocation and lockout settings. Reject
// unsupported versions to avoid silently restoring defaults.
const authorityImageVersion = 4

// A v5 reader restores persistent command audit configuration. Older images
// start with the same audit configuration as a newly manufactured device.
const commandAuditImageVersion = 5

// Version 6 uses wider hierarchy seeds and proofs even if no H-27 was provisioned.
const mlkemImageVersion = 6
const familyImageVersion = 7

// Older readers must reject an image with an active PCR policy instead
// of silently dropping the policy on restore.
const pcrPolicyImageVersion = 8

type image struct {
	Hierarchy  hierarchyState
	Allocation pcrAllocation
	PCRPolicy  pcrPolicy
	DAConfig   daParameters
	Version    int
	CounterMax uint64
	Seeds      hierarchySeeds
	Proofs     hierarchyProofs
	Objects    []objectImage
	NV         []nvImage
	DA         daState
	ClockMS    uint64
	ResetCount uint32
	RestartCnt uint32
	Safe       bool
	Shutdown   int
	Vendor     Vendor
	EKAlgs     []EKAlg
	EKCACert   []byte
	EKCAKey    []byte
	EKCAChain  [][]byte
	EKs        []ekImage

	CommandAudit *commandAuditState

	MLParameters uint32 // v7 records the enabled parameter sets even with no persistent keys
}

type nvImage struct {
	Origin  nvOrigin // absent in earlier gob images
	Index   uint32
	Public  []byte
	Data    []byte
	Written bool
	Auth    []byte
}

type ekImage struct {
	Alg     int
	Index   uint32
	Area    []byte
	Cert    []byte
	PrivKey []byte
}

// legacyNVOrigin runs once when restoring an older image. Require the
// provisioned public template and original certificate bytes, not just
// a familiar handle. A write lock may have been set after manufacture.
func (img *image) legacyNVOrigin(n nvImage, p *tpm2.TPMSNVPublic) nvOrigin {
	a := p.Attributes
	a.PlatformCreate = true
	a.WriteLocked = false
	if a != ekCertNVAttrs() || p.NameAlg != tpm2.TPMAlgSHA256 || len(p.AuthPolicy.Buffer) != 0 || len(n.Auth) != 0 {
		return nvCommandDefined
	}
	for _, ek := range img.EKs {
		if ek.Index == n.Index && EKAlg(ek.Alg).nvIndex() == p.NVIndex && bytes.Equal(ek.Cert, n.Data) {
			return nvProvisionedEK
		}
	}
	return nvCommandDefined
}

func (s *TPM) loadImage(img *image) error {
	required := img.MLParameters
	if img.Version < familyImageVersion {
		if required != 0 {
			return fmt.Errorf("%w: unexpected parameter sets", ErrState)
		}
		if img.Version == mlkemImageVersion {
			required = mlkem768Bit
		}
	} else if img.Version == familyImageVersion && required&mldsa65Bit == 0 {
		return fmt.Errorf("%w: missing ML-DSA parameter set", ErrState)
	}
	if required != s.profile.families.parameterSets() {
		return fmt.Errorf("%w: key family mismatch", ErrState)
	}
	if img.Version == pcrPolicyImageVersion {
		if !img.PCRPolicy.validFor(s.profile) {
			return fmt.Errorf("%w: invalid PCR policy or authorization group mismatch", ErrState)
		}
		s.device.pcrPolicy = img.PCRPolicy
	} else if img.PCRPolicy.Mask != 0 || img.PCRPolicy.Hash != 0 || len(img.PCRPolicy.Digest) != 0 {
		return fmt.Errorf("%w: PCR policy in an older image", ErrState)
	}
	if img.Version >= mlkemImageVersion {
		if err := img.validateMLProfile(s.profile.seedSize); err != nil {
			return err
		}
	}
	if err := s.restorePersistent(img); err != nil {
		return err
	}
	if img.Version < authorityImageVersion && (img.Hierarchy.configured() || len(img.Allocation.Banks) != 0 || img.DAConfig.Set || img.DA.RecoveryDisabled) {
		return fmt.Errorf("%w: authority state in an older image", ErrState)
	}
	if img.Version >= authorityImageVersion {
		if !s.profile.platform || !img.Hierarchy.valid() || !img.Allocation.valid() {
			return fmt.Errorf("%w: invalid hierarchy profile", ErrState)
		}
		s.device.hier = img.Hierarchy
		s.device.allocation = img.Allocation
		s.device.daConfig = img.DAConfig
	}
	s.device.commandAudit = defaultCommandAudit()
	if img.Version >= commandAuditImageVersion {
		if img.CommandAudit == nil || !img.CommandAudit.valid(s.supportsCommand) {
			return fmt.Errorf("%w: invalid command audit configuration", ErrState)
		}
		s.device.commandAudit = *img.CommandAudit
	} else if img.CommandAudit != nil {
		return fmt.Errorf("%w: unexpected command audit configuration", ErrState)
	}
	s.device.seeds = img.Seeds
	s.device.proofs = img.Proofs
	s.device.da = img.DA
	if s.profile.platform {
		// Older images zeroed failedTries when entering lockout. Preserve
		// their locked state, then use the configured recovery interval.
		s.device.da.restoreLegacyLockout(s.device.daConfig.limits())
	}
	s.device.clockMS = img.ClockMS
	s.device.resetCount = img.ResetCount
	s.device.restartCnt = img.RestartCnt
	s.life.safe = img.Safe
	s.cfg.vendor = normalizeVendor(img.Vendor)
	s.cfg.ekAlgs = img.EKAlgs
	s.life.shutdown = shutdownKind(img.Shutdown)

	s.device.nv = nvStore{areas: make(map[tpm2.TPMHandle]*nvArea), counterMax: img.CounterMax}
	for _, n := range img.NV {
		p, err := tpm2.Unmarshal[tpm2.TPMSNVPublic](n.Public)
		if err != nil {
			return fmt.Errorf("%w: NV public area: %v", ErrState, err)
		}
		if int(p.DataSize) > s.profile.nvIndexMax || uint32(p.NVIndex) != n.Index || len(n.Data) != int(p.DataSize) || nvSpecialDefinitionValid(p) != nil || (p.Attributes.NT != tpm2.TPMNTOrdinary && img.Version < persistentImageVersion) {
			return fmt.Errorf("%w: inconsistent NV index %#x", ErrState, n.Index)
		}
		if p.Attributes.NT == tpm2.TPMNTCounter && n.Written && binary.BigEndian.Uint64(n.Data) > img.CounterMax {
			return fmt.Errorf("%w: inconsistent NV counter %#x", ErrState, n.Index)
		}
		if n.Written != p.Attributes.Written {
			return fmt.Errorf("%w: inconsistent WRITTEN state for NV index %#x", ErrState, n.Index)
		}
		origin := n.Origin
		if origin == nvUnknown {
			origin = img.legacyNVOrigin(n, p)
		}
		if origin != nvCommandDefined && origin != nvProvisionedEK {
			return fmt.Errorf("%w: unknown origin for NV index %#x", ErrState, n.Index)
		}
		s.device.nv.define(&nvArea{
			origin: origin,
			Index:  tpm2.TPMHandle(n.Index), Public: p, Data: n.Data, Written: n.Written, Auth: n.Auth,
		})
	}
	key, err := x509.ParsePKCS8PrivateKey(img.EKCAKey)
	if err != nil {
		return fmt.Errorf("%w: EK CA key: %v", ErrState, err)
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return fmt.Errorf("%w: EK CA key is not a signer", ErrState)
	}
	cert, err := x509.ParseCertificate(img.EKCACert)
	if err != nil {
		return fmt.Errorf("%w: EK CA certificate: %v", ErrState, err)
	}
	chain := make([]*x509.Certificate, 0, len(img.EKCAChain))
	for _, der := range img.EKCAChain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%w: EK CA chain: %v", ErrState, err)
		}
		chain = append(chain, c)
	}
	s.device.ekCA = &CA{Cert: cert, Key: signer, Chain: chain}
	if len(chain) > 0 {
		s.device.ekRoot = chain[len(chain)-1]
	} else {
		s.device.ekRoot = cert
	}

	s.device.eks = map[EKAlg]*ekInfo{}
	for _, e := range img.EKs {
		if EKAlg(e.Alg) == EKMLKEM768 {
			if err := s.restoreKEMEndorsement(e); err != nil {
				return err
			}
			continue
		}
		priv, err := x509.ParsePKCS8PrivateKey(e.PrivKey)
		if err != nil {
			return fmt.Errorf("%w: EK key: %v", ErrState, err)
		}
		signer, ok := priv.(crypto.Signer)
		if !ok {
			return fmt.Errorf("%w: EK key is not a signer", ErrState)
		}
		area, err := tpm2.Unmarshal[tpm2.TPMTPublic](e.Area)
		if err != nil {
			return fmt.Errorf("%w: EK public area: %v", ErrState, err)
		}
		pub, err := tpm2.Pub(*area)
		if err != nil {
			return fmt.Errorf("%w: EK public key: %v", ErrState, err)
		}
		name, err := objectName(area)
		if err != nil {
			return fmt.Errorf("%w: EK name: %v", ErrState, err)
		}
		s.device.eks[EKAlg(e.Alg)] = &ekInfo{
			Alg: EKAlg(e.Alg), Index: tpm2.TPMHandle(e.Index),
			Name: name, Public: pub, Area: e.Area, Cert: e.Cert, Priv: signer,
		}
	}

	// Startup after restoring an image uses the saved shutdown marker. A
	// STATE marker selects Restart because a host image excludes live
	// session state.
	switch s.life.shutdown {
	case shutdownClear:
		return s.start(startReset)
	case shutdownState:
		return s.start(startRestart)
	default:
		return s.start(startUnorderly)
	}
}

func (s *TPM) encodeImage() ([]byte, error) {
	img := &image{
		Version:    stateVersion,
		CounterMax: s.device.nv.counterMax,
		Seeds:      s.device.seeds,
		Proofs:     s.device.proofs,
		DA:         s.device.da,
		ClockMS:    s.device.clockMS,
		ResetCount: s.device.resetCount,
		RestartCnt: s.device.restartCnt,
		Safe:       s.life.safe,
		Shutdown:   int(s.life.shutdown),
		Vendor:     s.cfg.vendor,
		EKAlgs:     s.cfg.ekAlgs,
	}
	for n := range s.device.nv.all() {
		a := n.Public.Attributes
		if s.profile.platform && (a.NT != tpm2.TPMNTOrdinary || a.WriteLocked || a.ReadLocked || a.ClearSTClear) {
			img.Version = persistentImageVersion
		}
		img.NV = append(img.NV, nvImage{
			Origin: n.origin,
			Index:  uint32(n.Index), Public: tpm2.Marshal(*n.Public),
			Data: n.Data, Written: n.Written, Auth: n.Auth,
		})
	}
	if img.CounterMax != 0 {
		img.Version = persistentImageVersion
	}
	sortNV(img.NV)
	if err := s.savePersistent(img); err != nil {
		return nil, err
	}
	if len(s.device.allocation.Banks) > 0 || s.device.hier.configured() || s.device.daConfig.Set || s.device.da.RecoveryDisabled {
		if img.Version < authorityImageVersion {
			img.Version = authorityImageVersion
		}
		img.Hierarchy = s.device.hier
		img.Allocation = s.device.allocation
		img.DAConfig = s.device.daConfig
	}
	if len(s.device.pcrPolicy.Digest) != 0 {
		img.PCRPolicy = s.device.pcrPolicy
		img.Version = pcrPolicyImageVersion
	}
	if max(img.Version, s.profile.minImageVersion) >= commandAuditImageVersion || !s.device.commandAudit.isDefault() {
		img.Version = max(img.Version, commandAuditImageVersion)
		img.CommandAudit = &s.device.commandAudit
	}
	img.Version = max(img.Version, s.profile.minImageVersion)
	if img.Version >= familyImageVersion {
		img.MLParameters = s.profile.families.parameterSets()
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(s.device.ekCA.Key)
	if err != nil {
		return nil, fmt.Errorf("tpmsim: marshalling EK CA key: %w", err)
	}
	img.EKCACert = s.device.ekCA.Cert.Raw
	img.EKCAKey = keyDER
	for _, c := range s.device.ekCA.Chain {
		img.EKCAChain = append(img.EKCAChain, c.Raw)
	}
	for _, alg := range s.cfg.ekAlgs {
		e := s.device.eks[alg]
		if e == nil {
			continue
		}
		var pk []byte
		if alg != EKMLKEM768 {
			pk, err = x509.MarshalPKCS8PrivateKey(e.Priv)
			if err != nil {
				return nil, fmt.Errorf("tpmsim: marshalling EK key: %w", err)
			}
		}
		img.EKs = append(img.EKs, ekImage{
			Alg: int(e.Alg), Index: uint32(e.Index), Area: e.Area, Cert: e.Cert, PrivKey: pk,
		})
	}
	return stateimage.Encode(img)
}

func sortNV(v []nvImage) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j].Index < v[j-1].Index; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// decodeImage requires a nonempty image. Check the framing and supported
// version before restoring device state.
func decodeImage(b []byte) (*image, error) {
	var img image
	if err := stateimage.Decode(b, &img); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrState, err)
	}
	if img.Version < stateVersion || img.Version > pcrPolicyImageVersion {
		return nil, fmt.Errorf("%w: version %d", ErrState, img.Version)
	}
	return &img, nil
}

func (img *image) validateMLProfile(seedSize int) error {
	if err := validateIdentity(img.Vendor, img.EKAlgs); err != nil || len(img.EKAlgs) == 0 || len(img.EKAlgs) != len(img.EKs) {
		return fmt.Errorf("%w: invalid endorsement inventory", ErrState)
	}
	for i, alg := range img.EKAlgs {
		if img.EKs[i].Alg != int(alg) || img.EKs[i].Index != uint32(alg.nvIndex()) {
			return fmt.Errorf("%w: inconsistent endorsement record", ErrState)
		}
	}
	for _, secret := range [][]byte{
		img.Seeds.Owner, img.Seeds.Endorsement, img.Seeds.Platform,
		img.Proofs.Owner, img.Proofs.Endorsement, img.Proofs.Platform,
	} {
		if len(secret) != seedSize {
			return fmt.Errorf("%w: invalid hierarchy material", ErrState)
		}
	}
	return nil
}
