package ekcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"testing"
	"time"
)

func TestIssuedURLsAndUsage(t *testing.T) {
	start := time.Unix(1_800_000_000, 0).UTC()
	end := start.Add(24 * time.Hour)
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := Root(issuerKey, start, end)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := Issue(issuer, issuerKey, Leaf{
		Public: &key.PublicKey, Manufacturer: "SIMU", Model: "unit", Serial: big.NewInt(17),
		NotBefore: start, NotAfter: end,
	})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := leaf.CheckSignatureFrom(issuer); err != nil {
		t.Fatal(err)
	}
	ca, dp := URLs(issuer)
	if len(leaf.IssuingCertificateURL) != 1 || leaf.IssuingCertificateURL[0] != ca ||
		len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != dp {
		t.Fatalf("unexpected lookups %v %v", leaf.IssuingCertificateURL, leaf.CRLDistributionPoints)
	}
	if leaf.KeyUsage != x509.KeyUsageKeyAgreement {
		t.Fatalf("ECC usage %v", leaf.KeyUsage)
	}
}
