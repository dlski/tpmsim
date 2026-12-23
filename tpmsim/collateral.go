package tpmsim

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/ekcert"
)

// ErrUnknownURL reports an issuer or revocation list outside this device.
var ErrUnknownURL = errors.New("tpmsim: unknown certificate URL")

// IssuerCertificate resolves a simulated EK leaf's AIA URL locally.
func (s *TPM) IssuerCertificate(url string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	issuer := s.device.ekCA.Cert
	caURL, _ := ekcert.URLs(issuer)
	if url != caURL {
		return nil, fmt.Errorf("%w: %s", ErrUnknownURL, url)
	}
	return bytes.Clone(issuer.Raw), nil
}

// RevocationList returns a fresh empty CRL signed by the simulated EK issuer.
func (s *TPM) RevocationList(url string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ca := s.device.ekCA
	_, crlURL := ekcert.URLs(ca.Cert)
	if url != crlURL {
		return nil, fmt.Errorf("%w: %s", ErrUnknownURL, url)
	}
	now := s.cfg.clock().Truncate(time.Second)
	return ekcert.CRL(ca.Cert, ca.Key, now, now.Add(24*time.Hour), 1)
}

// EKFixture is detached endorsement evidence for verifier tests. The
// certificate in a mismatch fixture belongs to a different public key.
type EKFixture struct {
	Algorithm   EKAlg
	Public      crypto.PublicKey
	Area        []byte
	Certificate []byte
	Chain       [][]byte
	Roots       [][]byte
	At          time.Time
	KeyMismatch bool
}

// EKFixtures returns one valid fixture per configured EK and, when available,
// one mismatched certificate. Every fixture owns its public key and buffers.
func (s *TPM) EKFixtures() []EKFixture {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.cfg.clock()
	var out []EKFixture
	for _, alg := range s.cfg.ekAlgs {
		ek := s.device.eks[alg]
		if ek == nil {
			continue
		}
		add := func(cert []byte, mismatch bool) {
			out = append(out, EKFixture{
				Algorithm: alg, Public: clonePublic(ek.Public), Area: bytes.Clone(ek.Area),
				Certificate: bytes.Clone(cert), Chain: s.issuerChain(),
				Roots: [][]byte{bytes.Clone(s.device.ekRoot.Raw)}, At: at, KeyMismatch: mismatch,
			})
		}
		add(ek.Cert, false)
		if wrong := s.wrongEKCertCached(alg); wrong != nil {
			add(wrong, true)
		}
	}
	return out
}

func (s *TPM) issuerChain() [][]byte {
	ca, root := s.device.ekCA, s.device.ekRoot
	out := [][]byte{}
	if ca.Cert != root {
		out = append(out, bytes.Clone(ca.Cert.Raw))
	}
	for _, c := range ca.Chain {
		if c != root {
			out = append(out, bytes.Clone(c.Raw))
		}
	}
	return out
}
