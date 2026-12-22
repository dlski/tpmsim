package tpmsim

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/binary"
	"fmt"

	stateimage "example.org/tpmsim/internal/image"

	"github.com/google/go-tpm/tpm2"
)

// stateVersion is the state-image format version.
//
// Version 2 removed the PCR banks: every start re-initialises the PCRs, so
// their values never survive an image, and storing them was misleading.
// A v3 image contains persistent handles. Older readers must refuse it rather
// than silently dropping keys. Keep v2 for devices without persistent objects.
const stateVersion = 2
const persistentImageVersion = 3

// A v4 reader must restore hierarchy credentials and lockout configuration.
// An older reader must refuse the image instead of opening with defaults.
const authorityImageVersion = 4

// image is the serialisable form of a TPM's persistent state.
type image struct {
	Hierarchy  hierarchyState
	Allocation pcrAllocation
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

// loadImage restores persistent state and performs the start the image calls for.
func (s *TPM) loadImage(img *image) error {
	if err := s.restorePersistent(img); err != nil {
		return err
	}
	if img.Version < authorityImageVersion && (img.Hierarchy.configured() || len(img.Allocation.Banks) != 0 || img.DAConfig.Set || img.DA.RecoveryDisabled) {
		return fmt.Errorf("%w: authority state in an older image", ErrState)
	}
	if img.Version == authorityImageVersion {
		if !s.profile.platform || !img.Hierarchy.valid() || !img.Allocation.valid() {
			return fmt.Errorf("%w: invalid hierarchy profile", ErrState)
		}
		s.device.hier = img.Hierarchy
		s.device.allocation = img.Allocation
		s.device.daConfig = img.DAConfig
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
		if uint32(p.NVIndex) != n.Index || len(n.Data) != int(p.DataSize) || nvSpecialDefinitionValid(p) != nil || (p.Attributes.NT != tpm2.TPMNTOrdinary && img.Version < persistentImageVersion) {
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

	// The start the image calls for: an orderly Shutdown(CLEAR) is a TPM Reset,
	// an orderly Shutdown(STATE) is a TPM Restart, and anything else is an
	// unorderly start.
	switch s.life.shutdown {
	case shutdownClear:
		return s.start(startReset)
	case shutdownState:
		return s.start(startRestart)
	default:
		return s.start(startUnorderly)
	}
}

// encodeImage serialises the current persistent state.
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
		img.Version = authorityImageVersion
		img.Hierarchy = s.device.hier
		img.Allocation = s.device.allocation
		img.DAConfig = s.device.daConfig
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
		pk, err := x509.MarshalPKCS8PrivateKey(e.Priv)
		if err != nil {
			return nil, fmt.Errorf("tpmsim: marshalling EK key: %w", err)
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

// decodeImage parses and verifies a state image. An empty image is invalid:
// only a nil Options.State means "no image supplied".
func decodeImage(b []byte) (*image, error) {
	var img image
	if err := stateimage.Decode(b, &img); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrState, err)
	}
	if img.Version < stateVersion || img.Version > authorityImageVersion {
		return nil, fmt.Errorf("%w: version %d", ErrState, img.Version)
	}
	return &img, nil
}
