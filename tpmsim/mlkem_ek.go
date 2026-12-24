package tpmsim

import (
	"bytes"
	"crypto/mlkem"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/ekcert"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
)

// Recreate H-27 from the same template and hierarchy as CreatePrimary.
// Only public endorsement data needs a second representation in the image.
func (s *TPM) kemEndorsement() (*ekInfo, error) {
	p := mlkem768.EKTemplate()
	o, err := generateKEM(&p, nil, s.device.seeds.Endorsement, "primary", nil)
	if err != nil {
		return nil, err
	}
	return &ekInfo{Alg: EKMLKEM768, Index: EKMLKEM768.nvIndex(), Area: o.Area, Name: o.Name, Public: o.kem.EncapsulationKey()}, nil
}

func (s *TPM) makeKEMEndorsement(start, end time.Time) error {
	e, err := s.kemEndorsement()
	if err != nil {
		return err
	}
	serial, err := s.newSerial()
	if err != nil {
		return err
	}
	e.Cert, err = s.issueEKCertificate(e.Public, serial, start, end)
	if err != nil {
		return err
	}
	if len(e.Cert) > s.profile.nvIndexMax {
		return fmt.Errorf("tpmsim: H-27 certificate exceeds NV index size")
	}
	s.device.eks[e.Alg] = e
	s.device.nv.defineEKCertNV(e.Alg, e.Cert)
	return nil
}

func (s *TPM) restoreKEMEndorsement(img ekImage) error {
	if !s.profile.families.mlkem || len(img.PrivKey) != 0 || s.device.eks[EKMLKEM768] != nil {
		return fmt.Errorf("%w: unexpected H-27", ErrState)
	}
	e, err := s.kemEndorsement()
	if err != nil || uint32(e.Index) != img.Index || !bytes.Equal(e.Area, img.Area) {
		return fmt.Errorf("%w: H-27 identity", ErrState)
	}
	cert, err := x509.ParseCertificate(img.Cert)
	if err != nil || cert.CheckSignatureFrom(s.device.ekCA.Cert) != nil || !ekcert.MatchesKEM(cert, e.Public.(*mlkem.EncapsulationKey768)) {
		return fmt.Errorf("%w: H-27 certificate", ErrState)
	}
	e.Cert = img.Cert
	s.device.eks[e.Alg] = e
	return nil
}
