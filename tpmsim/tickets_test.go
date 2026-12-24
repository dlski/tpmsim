package tpmsim

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestNullHierarchyProofLifetime(t *testing.T) {
	s := resumeTestOpen(t, true)
	original := bytes.Clone(s.ticketProof(tpm2.TPMRHNull))
	check := func(device *TPM, transition string, same bool) {
		t.Helper()
		proof := device.ticketProof(tpm2.TPMRHNull)
		if len(proof) != 64 || bytes.Equal(proof, make([]byte, 64)) {
			t.Fatalf("%s left the NULL proof uninitialized", transition)
		}
		if bytes.Equal(proof, original) != same {
			t.Fatalf("%s: expected NULL proof preserved = %t", transition, same)
		}
	}
	start := func(shutdown, startup tpm2.TPMSU) {
		t.Helper()
		resumeTestShutdown(t, s, shutdown)
		rc, _ := resumeTestCall(t, s, tpm2.TPMCCStartup, byte(startup>>8), byte(startup))
		if rc != 0 {
			t.Fatalf("Startup(%#x): %#x", startup, rc)
		}
	}

	check(s, "open", true)
	if err := s.Restart(); err != nil {
		t.Fatal(err)
	}
	check(s, "host restart", true)
	start(tpm2.TPMSUState, tpm2.TPMSUState)
	check(s, "resume", true)
	start(tpm2.TPMSUState, tpm2.TPMSUClear)
	check(s, "wire restart", true)
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(s.Transport()); err != nil {
		t.Fatal(err)
	}
	check(s, "Clear", true)

	state, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	check(resumeTestOpen(t, true, WithState(state)), "reopen", false)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	check(s, "host reset", false)
	original = bytes.Clone(s.ticketProof(tpm2.TPMRHNull))
	start(tpm2.TPMSUClear, tpm2.TPMSUClear)
	check(s, "wire reset", false)
}
