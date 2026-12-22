package alg

import (
	"github.com/google/go-tpm/tpm2"
	"testing"
)

func TestHashSelection(t *testing.T) {
	for id, n := range map[tpm2.TPMAlgID]int{tpm2.TPMAlgSHA1: 20, tpm2.TPMAlgSHA256: 32, tpm2.TPMAlgSHA384: 48, tpm2.TPMAlgSHA512: 64} {
		h, ok := LookupHash(id)
		if !ok || h.ID != id || h.Size() != n || len(Digest(id, nil)) != n || DigestSize(id) != n {
			t.Fatalf("inconsistent digest size for %v", id)
		}
	}
	if _, ok := CryptoHash(tpm2.TPMAlgNull); ok || Digest(tpm2.TPMAlgNull, nil) != nil || DigestSize(tpm2.TPMAlgNull) != 0 {
		t.Fatal("unknown hash selected a default")
	}
}
