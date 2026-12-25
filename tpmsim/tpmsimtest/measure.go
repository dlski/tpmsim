package tpmsimtest

import (
	"crypto/sha256"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// MeasureSHA256 extends one SHA-256 PCR on a test transport in event order.
// Each event is raw data. For existing digests or multiple banks, send
// tpm2.PCRExtend directly. Earlier extends survive a later refusal.
func MeasureSHA256(t testing.TB, tr transport.TPM, index uint8, events ...[]byte) {
	t.Helper()
	for i, event := range events {
		digest := sha256.Sum256(event)
		_, err := (tpm2.PCRExtend{
			PCRHandle: tpm2.TPMHandle(index),
			Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
				{HashAlg: tpm2.TPMAlgSHA256, Digest: digest[:]},
			}},
		}).Execute(tr)
		if err != nil {
			t.Fatalf("extend SHA-256 PCR %d, event %d: %v", index, i+1, err)
		}
	}
}
