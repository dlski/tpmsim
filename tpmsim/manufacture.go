package tpmsim

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/sha512"
	"fmt"
	"io"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/ekcert"
	"github.com/dlski/tpmsim/tpmsim/internal/keygen"
	"github.com/google/go-tpm/tpm2"
)

// validateIdentity checks manufacture inputs only. A restored device retains
// its original identity.
func validateIdentity(v Vendor, algs []EKAlg) error {
	if v.Manufacturer != "" {
		if len(v.Manufacturer) != 4 {
			return fmt.Errorf("tpmsim: manufacturer must be four ASCII bytes")
		}
		for _, r := range v.Manufacturer {
			if r > 127 {
				return fmt.Errorf("tpmsim: manufacturer must be four ASCII bytes")
			}
		}
	}
	if len(v.Model) > 16 {
		return fmt.Errorf("tpmsim: model exceeds 16 bytes")
	}
	seen := make(map[EKAlg]bool)
	for _, alg := range algs {
		if alg.nvIndex() == 0 {
			return fmt.Errorf("tpmsim: unsupported EK algorithm %d", int(alg))
		}
		if seen[alg] {
			return fmt.Errorf("tpmsim: duplicate EK algorithm %s", alg)
		}
		seen[alg] = true
	}
	return nil
}

func (s *TPM) manufacture(supplied *CA) error {
	labels := []struct {
		dst *[]byte
		why string
	}{
		{&s.device.seeds.Endorsement, "tpmsim/seed/endorsement"},
		{&s.device.seeds.Owner, "tpmsim/seed/owner"},
		{&s.device.seeds.Platform, "tpmsim/seed/platform"},
		{&s.device.proofs.Endorsement, "tpmsim/proof/endorsement"},
		{&s.device.proofs.Owner, "tpmsim/proof/owner"},
		{&s.device.proofs.Platform, "tpmsim/proof/platform"},
	}
	for _, l := range labels {
		v, err := s.deriveSeed(l.why)
		if err != nil {
			return err
		}
		*l.dst = v
	}
	now := s.cfg.clock().Truncate(time.Second)
	notBefore := now.Add(-time.Hour)
	notAfter := time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

	ca := supplied
	if ca == nil {
		var key *ecdsa.PrivateKey
		if s.cfg.seed != nil {
			k, err := DeriveKey(s.cfg.seed, "tpmsim/ekca/root", "P-256")
			if err != nil {
				return err
			}
			key = k.(*ecdsa.PrivateKey)
		} else {
			k, err := ecdsa.GenerateKey(elliptic.P256(), s.cfg.rand)
			if err != nil {
				return fmt.Errorf("tpmsim: generating EK CA key: %w", err)
			}
			key = k
		}
		root, err := ekcert.Root(key, notBefore, notAfter)
		if err != nil {
			return fmt.Errorf("tpmsim: generating EK CA: %w", err)
		}
		ca = &CA{Cert: root, Key: key}
	}
	if ca.Cert == nil || ca.Key == nil {
		return fmt.Errorf("tpmsim: EKCA needs both Cert and Key: %w", ErrState)
	}
	for i, cert := range ca.Chain {
		if cert == nil {
			return fmt.Errorf("tpmsim: nil EKCA chain certificate at index %d: %w", i, ErrState)
		}
	}
	s.device.ekCA = ca
	if len(ca.Chain) > 0 {
		s.device.ekRoot = ca.Chain[len(ca.Chain)-1]
	} else {
		s.device.ekRoot = ca.Cert
	}

	s.device.persistent = make(map[tpm2.TPMHandle]*object)
	s.device.nv = newNVStore()
	s.device.commandAudit = defaultCommandAudit()
	s.device.eks = map[EKAlg]*ekInfo{}
	for _, alg := range s.cfg.ekAlgs {
		if err := s.makeEK(alg, notBefore, notAfter); err != nil {
			return err
		}
	}
	s.device.clockMS = 0
	s.device.da = daState{}
	return s.start(startManufacture)
}

func (s *TPM) deriveSeed(label string) ([]byte, error) {
	if s.cfg.seed != nil {
		// Retain the original derivation label for v6 device identities.
		if s.profile.seedDomain != "" {
			return hkdf.Key(sha512.New, s.cfg.seed, nil, s.profile.seedDomain+label, s.profile.seedSize)
		}
		k, err := keygen.Seed(s.cfg.seed, label)
		if err != nil {
			return nil, fmt.Errorf("tpmsim: deriving %s: %w", label, err)
		}
		return k, nil
	}
	b := make([]byte, s.profile.seedSize)
	if _, err := io.ReadFull(s.cfg.rand, b); err != nil {
		return nil, fmt.Errorf("tpmsim: drawing %s: %w", label, err)
	}
	return b, nil
}
