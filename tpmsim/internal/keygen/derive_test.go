package keygen

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"testing"
)

// The public fingerprint comes from the original seeded device. Renaming
// the Go module must never change a fixture's derivation domain.
func TestSeedCompatibility(t *testing.T) {
	k, err := DeriveKey([]byte("regression"), "keygen", "P-256")
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.(*ecdsa.PrivateKey).PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	const want = "a30194f483bb7ad8b3c8e52cf6c672e02dde6ca8b4c1db23980c4a1aa5bf8654"
	if got := fmt.Sprintf("%x", sha256.Sum256(der)); got != want {
		t.Fatalf("fixture identity = %s, want %s", got, want)
	}
}
