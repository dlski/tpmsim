package conformance_test

import (
	"bytes"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
)

func TestIssuerAndRevocationList(t *testing.T) {
	now := time.Date(2037, 7, 7, 7, 7, 7, 0, time.UTC)
	s := newTPM(t, tpmsim.WithClock(func() time.Time { return now }), tpmsim.WithSeed([]byte("collateral")))

	cert, err := x509.ParseCertificate(s.EKCertificate(tpmsim.EKRSA2048))
	if err != nil {
		t.Fatalf("EK certificate: %v", err)
	}
	if len(cert.IssuingCertificateURL) != 1 || len(cert.CRLDistributionPoints) != 1 {
		t.Fatalf("AIA %v, CRLDP %v", cert.IssuingCertificateURL, cert.CRLDistributionPoints)
	}
	issuer, err := s.IssuerCertificate(cert.IssuingCertificateURL[0])
	if err != nil {
		t.Fatalf("Issuer: %v", err)
	}
	if !bytes.Equal(issuer, s.EKCA().Cert.Raw) {
		t.Fatal("Issuer did not return the EK CA certificate")
	}
	crlDER, err := s.RevocationList(cert.CRLDistributionPoints[0])
	if err != nil {
		t.Fatalf("CRL: %v", err)
	}
	crl, err := x509.ParseRevocationList(crlDER)
	if err != nil {
		t.Fatalf("parsing the CRL: %v", err)
	}
	if err := crl.CheckSignatureFrom(s.EKCA().Cert); err != nil {
		t.Fatalf("CRL signature: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 0 {
		t.Fatal("the CRL is not empty")
	}
	if !crl.ThisUpdate.Equal(now.Truncate(time.Second)) || !crl.NextUpdate.Equal(crl.ThisUpdate.Add(24*time.Hour)) {
		t.Fatalf("CRL window %v..%v", crl.ThisUpdate, crl.NextUpdate)
	}
	for _, url := range []string{"http://tpmsim.invalid/ca/0000000000000000.cer", "http://tpmsim.invalid/crl/x.crl"} {
		if _, err := s.IssuerCertificate(url); !errors.Is(err, tpmsim.ErrUnknownURL) {
			t.Fatalf("Issuer(%s): %v, want ErrUnknownURL", url, err)
		}
		if _, err := s.RevocationList(url); !errors.Is(err, tpmsim.ErrUnknownURL) {
			t.Fatalf("CRL(%s): %v, want ErrUnknownURL", url, err)
		}
	}

	issuer[0] ^= 0xff
	again, err := s.IssuerCertificate(cert.IssuingCertificateURL[0])
	if err != nil || !bytes.Equal(again, s.EKCA().Cert.Raw) {
		t.Fatalf("issuer alias or read error: %v", err)
	}
	cases := s.EKFixtures()
	if len(cases) != 4 {
		t.Fatalf("got %d fixtures", len(cases))
	}
	for i, f := range cases {
		leaf, err := x509.ParseCertificate(f.Certificate)
		if err != nil {
			t.Fatal(err)
		}
		if f.KeyMismatch != (i%2 == 1) || f.KeyMismatch == publicEqual(leaf.PublicKey, f.Public) {
			t.Fatalf("fixture %d: unexpected key pairing", i)
		}
	}
}
