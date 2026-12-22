package refsim

import (
	"crypto/sha256"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestPolicyRestrictions(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			other := sha256.Sum256([]byte("other digest"))
			second := tpm2.Marshal(tpm2.TPM2BDigest{Buffer: other[:]})
			digest := sha256.Sum256([]byte("test restriction"))
			encoded := tpm2.Marshal(tpm2.TPM2BDigest{Buffer: digest[:]})
			// These assertions share a single slot. Check the digest after
			// acceptance and again after trying to replace it with a different kind.
			for _, tc := range []struct {
				name          string
				set, conflict tpm2.TPMCC
			}{
				{"cpHash", tpm2.TPMCCPolicyCpHash, tpm2.TPMCCPolicyNameHash},
				{"nameHash", tpm2.TPMCCPolicyNameHash, tpm2.TPMCCPolicyTemplate},
				{"templateThenNameHash", tpm2.TPMCCPolicyTemplate, tpm2.TPMCCPolicyNameHash},
				{"template", tpm2.TPMCCPolicyTemplate, tpm2.TPMCCPolicyCpHash},
			} {
				t.Run(tc.name, func(t *testing.T) {
					ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
					defer func() { (tpm2.FlushContext{FlushHandle: ps}).Execute(tr) }()
					sendPolicyWithoutAuth(t, tr, tc.set, ps, encoded)
					want := policyStateHash(make([]byte, 32), policyCCBytes(tc.set), digest[:])
					if got := readPolicyStateDigest(t, tr, ps); got != want {
						t.Fatalf("digest %x, want %x", got, want)
					}
					// Part 3 §23.21 requires CPHASH here. The tested libtpms
					// accepts Template after NameHash, but rejects the reverse.
					expectedRC := tpm2.TPMRCCPHash
					if engine == "swtpm" && tc.set == tpm2.TPMCCPolicyNameHash && tc.conflict == tpm2.TPMCCPolicyTemplate {
						expectedRC = tpm2.TPMRCSuccess
						want = policyStateHash(want[:], policyCCBytes(tc.conflict), other[:])
					}
					if rc := policyResult(t, tr, tc.conflict, ps, second); rc != expectedRC {
						t.Fatalf("second assertion: %#x, want %#x", uint32(rc), uint32(expectedRC))
					}
					if got := readPolicyStateDigest(t, tr, ps); got != want {
						t.Fatalf("digest after second assertion %x, want %x", got, want)
					}
				})
			}
			t.Run("nvWritten", func(t *testing.T) {
				ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				defer func() { (tpm2.FlushContext{FlushHandle: ps}).Execute(tr) }()
				cmd := tpm2.PolicyNVWritten{PolicySession: ps, WrittenSet: true}
				if _, err := cmd.Execute(tr); err != nil {
					t.Fatal(err)
				}
				want := policyStateHash(make([]byte, 32), policyCCBytes(tpm2.TPMCCPolicyNvWritten), []byte{1})
				if got := readPolicyStateDigest(t, tr, ps); got != want {
					t.Fatalf("digest %x, want %x", got, want)
				}
				cmd.WrittenSet = false
				_, err := cmd.Execute(tr)
				wantValueAtParameter(t, err, 1)
				if got := readPolicyStateDigest(t, tr, ps); got != want {
					t.Fatalf("refusal changed digest to %x", got)
				}
			})
		})
	}
}
