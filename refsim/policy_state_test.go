package refsim

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

type policyStatePoint struct {
	name   string
	digest [32]byte
}

// policyStateHash applies one TCG policy extension: H(oldState || parts).
func policyStateHash(state []byte, parts ...[]byte) [32]byte {
	h := sha256.New()
	h.Write(state)
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func policyCCBytes(cc tpm2.TPMCC) []byte {
	return binary.BigEndian.AppendUint32(nil, uint32(cc))
}

func startPolicyStateSession(t *testing.T, tr transport.TPM, typ tpm2.TPMSE) tpm2.TPMHandle {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession(%v): %v", typ, err)
	}
	return r.SessionHandle
}

func readPolicyStateDigest(t *testing.T, tr transport.TPM, sess tpm2.TPMHandle) [32]byte {
	t.Helper()
	r, err := (tpm2.PolicyGetDigest{PolicySession: sess}).Execute(tr)
	if err != nil {
		t.Fatalf("PolicyGetDigest: %v", err)
	}
	if len(r.PolicyDigest.Buffer) != sha256.Size {
		t.Fatalf("PolicyGetDigest returned %d bytes, want %d", len(r.PolicyDigest.Buffer), sha256.Size)
	}
	var out [32]byte
	copy(out[:], r.PolicyDigest.Buffer)
	return out
}

// go-tpm v0.9.8 has command codes but no typed PolicyPassword, PolicyLocality
// or PolicyRestart commands.
func sendPolicyWithoutAuth(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, sess tpm2.TPMHandle, params []byte) {
	t.Helper()
	if rc := policyResult(t, tr, cc, sess, params); rc != 0 {
		t.Fatalf("TPM2 command %#x returned %v", uint32(cc), rc)
	}
}

// policyResult sends a one-handle policy command without an authorization area.
func policyResult(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, sess tpm2.TPMHandle, params []byte) tpm2.TPMRC {
	t.Helper()
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTNoSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(14+len(params)))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(cc))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(sess))
	cmd = append(cmd, params...)
	rsp, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("TPM2 command %#x: %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("TPM2 command %#x returned %d bytes", uint32(cc), len(rsp))
	}
	return tpm2.TPMRC(responseCode(rsp))
}

// collectPolicyStates runs a trial digest progression and a real-policy
// refusal on one TPM. Every sampled digest is checked against the TCG
// extension formula before it is added to the trace.
func collectPolicyStates(t *testing.T, tr transport.TPM) []policyStatePoint {
	t.Helper()
	var trace []policyStatePoint
	zero := [32]byte{}
	cc := policyCCBytes

	trial := startPolicyStateSession(t, tr, tpm2.TPMSETrial)
	recordTrial := func(name string, want [32]byte) {
		t.Helper()
		got := readPolicyStateDigest(t, tr, trial)
		if got != want {
			t.Fatalf("%s: digest = %x, want %x", name, got, want)
		}
		trace = append(trace, policyStatePoint{name: name, digest: got})
	}

	recordTrial("trial-initial", zero)

	if _, err := (tpm2.PolicyCommandCode{
		PolicySession: trial,
		Code:          tpm2.TPMCCSign,
	}).Execute(tr); err != nil {
		t.Fatalf("PolicyCommandCode: %v", err)
	}
	d1 := policyStateHash(zero[:], cc(tpm2.TPMCCPolicyCommandCode), cc(tpm2.TPMCCSign))
	recordTrial("trial-command-code", d1)

	if _, err := (tpm2.PolicyAuthValue{PolicySession: trial}).Execute(tr); err != nil {
		t.Fatalf("PolicyAuthValue: %v", err)
	}
	d2 := policyStateHash(d1[:], cc(tpm2.TPMCCPolicyAuthValue))
	recordTrial("trial-auth-value", d2)

	// PolicyPassword extends the digest with TPM_CC_PolicyAuthValue.
	sendPolicyWithoutAuth(t, tr, tpm2.TPMCCPolicyPassword, trial, nil)
	d3 := policyStateHash(d2[:], cc(tpm2.TPMCCPolicyAuthValue))
	recordTrial("trial-password", d3)

	sendPolicyWithoutAuth(t, tr, tpm2.TPMCCPolicyLocality, trial, []byte{0x01})
	d4 := policyStateHash(d3[:], cc(tpm2.TPMCCPolicyLocality), []byte{0x01})
	recordTrial("trial-locality", d4)

	other := bytes.Repeat([]byte{0x5a}, sha256.Size)
	if _, err := (tpm2.PolicyOr{
		PolicySession: trial,
		PHashList: tpm2.TPMLDigest{Digests: []tpm2.TPM2BDigest{
			{Buffer: d4[:]},
			{Buffer: other},
		}},
	}).Execute(tr); err != nil {
		t.Fatalf("PolicyOr: %v", err)
	}
	// PolicyOR resets the state to zero before hashing the ordered digest list.
	d5 := policyStateHash(zero[:], cc(tpm2.TPMCCPolicyOR), d4[:], other)
	recordTrial("trial-policy-or", d5)

	sendPolicyWithoutAuth(t, tr, tpm2.TPMCCPolicyRestart, trial, nil)
	recordTrial("trial-restart", zero)

	// From the same zero state, PolicyAuthValue and PolicyPassword produce the
	// same SHA-256 digest.
	if _, err := (tpm2.PolicyAuthValue{PolicySession: trial}).Execute(tr); err != nil {
		t.Fatalf("PolicyAuthValue after restart: %v", err)
	}
	authDigest := policyStateHash(zero[:], cc(tpm2.TPMCCPolicyAuthValue))
	recordTrial("trial-auth-value-after-restart", authDigest)

	sendPolicyWithoutAuth(t, tr, tpm2.TPMCCPolicyRestart, trial, nil)
	recordTrial("trial-restart-before-password", zero)

	sendPolicyWithoutAuth(t, tr, tpm2.TPMCCPolicyPassword, trial, nil)
	recordTrial("trial-password-after-restart", authDigest)

	// A real policy refuses a conflicting command-code assertion without
	// changing its digest and remains usable for a later assertion.
	real := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
	if _, err := (tpm2.PolicyCommandCode{
		PolicySession: real,
		Code:          tpm2.TPMCCGetRandom,
	}).Execute(tr); err != nil {
		t.Fatalf("real PolicyCommandCode: %v", err)
	}
	realD1 := policyStateHash(zero[:], cc(tpm2.TPMCCPolicyCommandCode), cc(tpm2.TPMCCGetRandom))
	recordReal := func(name string, want [32]byte) {
		t.Helper()
		got := readPolicyStateDigest(t, tr, real)
		if got != want {
			t.Fatalf("%s: digest = %x, want %x", name, got, want)
		}
		trace = append(trace, policyStatePoint{name: name, digest: got})
	}
	recordReal("real-command-code", realD1)

	_, err := (tpm2.PolicyCommandCode{
		PolicySession: real,
		Code:          tpm2.TPMCCPCRRead,
	}).Execute(tr)
	var detail tpm2.TPMFmt1Error
	if !errors.Is(err, tpm2.TPMRCValue) || !errors.As(err, &detail) {
		t.Fatalf("conflicting real PolicyCommandCode = %v, want TPM_RC_VALUE at parameter 1", err)
	}
	if ok, param := detail.Parameter(); !ok || param != 1 {
		t.Fatalf("conflicting real PolicyCommandCode parameter = %d (parameter=%t), want parameter 1", param, ok)
	}
	recordReal("real-after-refusal", realD1)

	if _, err := (tpm2.PolicyAuthValue{PolicySession: real}).Execute(tr); err != nil {
		t.Fatalf("PolicyAuthValue after refusal: %v", err)
	}
	realD2 := policyStateHash(realD1[:], cc(tpm2.TPMCCPolicyAuthValue))
	recordReal("real-usable-after-refusal", realD2)

	return trace
}

func TestDifferentialPolicyState(t *testing.T) {
	traces := make(map[string][]policyStatePoint, 2)
	// Run the engines sequentially, each with its own fresh device.
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			traces[engine] = collectPolicyStates(t, tr)
		})
	}

	if _, ok := traces["platform"]; !ok {
		return // A filtered run still checks each digest against the host calculation.
	}
	for engine, trace := range traces {
		if len(trace) == 0 || len(trace) != len(traces["platform"]) {
			t.Fatalf("%s: incomplete policy trace", engine)
		}
		for i, point := range trace {
			if want := traces["platform"][i]; point != want {
				t.Errorf("%s step %d: %s/%x, platform %s/%x", engine, i, point.name, point.digest, want.name, want.digest)
			}
		}
	}
}
