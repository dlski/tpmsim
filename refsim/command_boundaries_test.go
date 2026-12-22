package refsim

import (
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// A correctly framed surplus byte belongs to the parameter area. Start with
// a nonzero digest so an accidental reset is observable as well as an extension.
func TestPolicyParameterEnd(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			h := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
			sendPolicyWithoutAuth(t, tr, tpm2.TPMCCPolicyAuthValue, h, nil)
			initial := readPolicyStateDigest(t, tr, h)
			for _, tc := range []struct {
				cc     tpm2.TPMCC
				params []byte
			}{
				{tpm2.TPMCCPolicyRestart, nil},
				{tpm2.TPMCCPolicyAuthValue, nil},
				{tpm2.TPMCCPolicyPassword, nil},
				{tpm2.TPMCCPolicyGetDigest, nil},
				{tpm2.TPMCCPolicyCommandCode, binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCCGetRandom))},
				{tpm2.TPMCCPolicyCpHash, tpm2.Marshal(tpm2.TPM2BDigest{Buffer: initial[:]})},
			} {
				body := binary.BigEndian.AppendUint32(nil, uint32(h))
				body = append(body, tc.params...)
				cmd := commandFrame(tpm2.TPMSTNoSessions, tc.cc, append(body, 1))
				if rc, _ := sendFrame(t, tr, cmd); rc != uint32(tpm2.TPMRCSize) {
					t.Errorf("command %#x with trailing data: rc=%#x, want SIZE", tc.cc, rc)
				}
				if initial != readPolicyStateDigest(t, tr, h) {
					t.Fatalf("command %#x changed policy on refusal", tc.cc)
				}
			}
			sendPolicyWithoutAuth(t, tr, tpm2.TPMCCPolicyRestart, h, nil)
			if readPolicyStateDigest(t, tr, h) != [32]byte{} {
				t.Fatal("valid restart did not reset the policy")
			}
		})
	}
}

// The wire bound applies before the password-specific empty nonce rule.
// Only a successful change can require the new password on the next command.
func TestPasswordNonceSize(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			for _, tc := range []struct {
				n    int
				want uint32
			}{
				{65, uint32(tpm2.TPMRCSize) | 0x900},
				{64, uint32(tpm2.TPMRCNonce) | 0x900},
				{1, uint32(tpm2.TPMRCNonce) | 0x900},
				{0, 0},
			} {
				a := tpm2.Marshal(tpm2.TPMSAuthCommand{Handle: tpm2.TPMRSPW, Nonce: tpm2.TPM2BNonce{Buffer: make([]byte, tc.n)}})
				body := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner))
				body = binary.BigEndian.AppendUint32(body, uint32(len(a)))
				body = append(body, a...)
				body = append(body, tpm2.Marshal(tpm2.TPM2BAuth{Buffer: []byte("new")})...)
				cmd := commandFrame(tpm2.TPMSTSessions, tpm2.TPMCCHierarchyChanegAuth, body)
				if rc, _ := sendFrame(t, tr, cmd); rc != tc.want {
					t.Errorf("nonce length %d: rc=%#x, want %#x", tc.n, rc, tc.want)
				}
			}
			_, err := (tpm2.HierarchyChangeAuth{AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth([]byte("new"))}}).Execute(tr)
			if err != nil {
				t.Fatalf("restore owner authorization: %v", err)
			}
		})
	}
}
