package refsim

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

func TestMLDSAOpenSSL(t *testing.T) {
	bin := os.Getenv("TPMSIM_OPENSSL")
	if bin == "" {
		t.Skip("set TPMSIM_OPENSSL to an OpenSSL 3.5+ executable")
	}
	d, err := tpmsim.NewBuilder().WithMLDSA().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	public, err := mldsa65.Parse(ak.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), public.Unique)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	statement, sig, err := mldsa65.Quote(tr, tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}, nil, []byte("OpenSSL statement verification"), tpm2.TPMLPCRSelection{})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("ak.pem", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	write("signature", sig)
	verify := func() ([]byte, error) {
		cmd := exec.Command(bin, "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "ak.pem", "-sigfile", "signature", "-in", "statement")
		cmd.Dir = dir
		return cmd.CombinedOutput()
	}
	write("statement", statement)
	if out, err := verify(); err != nil {
		t.Fatalf("OpenSSL rejected quote: %v %s", err, out)
	}
	statement[len(statement)-1] ^= 1
	write("statement", statement)
	if _, err := verify(); err == nil {
		t.Fatal("OpenSSL accepted altered statement")
	}
}
