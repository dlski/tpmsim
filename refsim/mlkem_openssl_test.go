package refsim

import (
	"bytes"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// TestMLKEMOpenSSL requires OpenSSL 3.5 or later. This checks an independent
// software peer and certificate parser, not another TPM's command semantics.
func TestMLKEMOpenSSL(t *testing.T) {
	bin := os.Getenv("TPMSIM_OPENSSL")
	if bin == "" {
		t.Skip("set TPMSIM_OPENSSL to an OpenSSL 3.5+ executable")
	}
	dir := t.TempDir()
	write := func(name string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command(bin, args...)
		cmd.Dir = dir
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("openssl %s: %v %s", args[0], err, stderr.String())
		}
	}
	d, err := tpmsim.NewBuilder().WithMLKEM().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	write("issuer.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.EKCA().Cert.Raw}))
	write("ek.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.EKCertificate(tpmsim.EKMLKEM768)}))
	run("verify", "-CAfile", "issuer.pem", "ek.pem")
	run("x509", "-in", "ek.pem", "-pubkey", "-noout", "-out", "ek.pub")
	run("pkeyutl", "-encap", "-pubin", "-inkey", "ek.pub", "-out", "ek.ct", "-secret", "ek.shared")

	// Use the simulator as the recipient for OpenSSL.
	k, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mlkem768.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	p, err := mlkem768.Parse(k.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	type publicKeyInfo struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	der, err := asn1.Marshal(publicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}},
		Key:       asn1.BitString{Bytes: p.Unique, BitLength: len(p.Unique) * 8},
	})
	if err != nil {
		t.Fatal(err)
	}
	write("recipient.der", der)
	run("pkeyutl", "-encap", "-pubin", "-inkey", "recipient.der", "-out", "kem.ct", "-secret", "kem.shared")
	got, err := mlkem768.Decapsulate(tr, tpm2.NamedHandle{Handle: k.ObjectHandle, Name: k.Name}, nil, read("kem.ct"))
	if err != nil || !bytes.Equal(got, read("kem.shared")) {
		t.Fatal("OpenSSL encapsulation mismatch", err)
	}

	// Use an OpenSSL key as the public-only object on the simulator.
	run("genpkey", "-algorithm", "ML-KEM-768", "-out", "private.pem")
	run("pkey", "-in", "private.pem", "-pubout", "-outform", "DER", "-out", "public.der")
	var spki publicKeyInfo
	if rest, err := asn1.Unmarshal(read("public.der"), &spki); err != nil || len(rest) != 0 {
		t.Fatal("invalid OpenSSL public key")
	}
	external := mlkem768.Template()
	external.Unique = spki.Key.Bytes
	ext, err := (tpm2.LoadExternal{Hierarchy: tpm2.TPMRHNull, InPublic: external.TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	secret, ct, err := mlkem768.Encapsulate(tr, tpm2.NamedHandle{Handle: ext.ObjectHandle, Name: ext.Name}, nil)
	if err != nil {
		t.Fatal(err)
	}
	write("from-tpm.ct", ct)
	run("pkeyutl", "-decap", "-inkey", "private.pem", "-in", "from-tpm.ct", "-out", "from-tpm.shared")
	if !bytes.Equal(secret, read("from-tpm.shared")) {
		t.Fatal("OpenSSL decapsulation mismatch")
	}
}
