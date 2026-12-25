package tpmsimtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/internal/ekcert"
)

// NewVendor returns a detached test trust anchor and a reusable manufacture
// option. Give the root to the verifier and the option to New or Builder.With.
// Each call makes a new root, even for the same identity. Devices made with
// one option share an EK issuer but generate their own keys by default.
//
// The root key is discarded. The intermediate has no revocation source.
// Each image includes the intermediate signing key for testing.
// For caller-owned issuers use tpmsim.WithEKCA.
func NewVendor(t testing.TB, identity tpmsim.Vendor) (*x509.Certificate, tpmsim.Option) {
	t.Helper()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Device clocks in tests can start at the Unix epoch.
	root, err := ekcert.Root(rootKey, time.Unix(0, 0).UTC(), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tpmsim test EK issuer"},
		NotBefore:             root.NotBefore,
		NotAfter:              root.NotAfter,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, issuer, root, &issuerKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := x509.ParseCertificate(bytes.Clone(root.Raw))
	if err != nil {
		t.Fatal(err)
	}
	ca := &tpmsim.CA{Cert: cert, Key: issuerKey, Chain: []*x509.Certificate{root}}
	return anchor, func(opts *tpmsim.Options) {
		opts.Vendor = identity
		opts.EKCA = ca
	}
}

// Checkpoint captures persistent state for independent test devices. Apply the
// returned option with the original profile and key families. Close the device
// first for an orderly startup. A running image without a shutdown marker
// models power loss on reopen and reports an unsafe clock. Checkpoint itself
// never closes the device. Loaded resources, live PCRs and traces do not resume.
// The option holds secrets in memory. An existing WithStatePath file takes priority.
func Checkpoint(t testing.TB, device *tpmsim.TPM) tpmsim.Option {
	t.Helper()
	image, err := device.State()
	if err != nil {
		t.Fatalf("capture TPM state: %v", err)
	}
	return func(opts *tpmsim.Options) {
		opts.State = bytes.Clone(image)
	}
}
