package conformance_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestPCRExtendGeneration(t *testing.T) {
	tr := openBasicPlatform(t).Transport()
	policy := tpm2.PolicyPCR{
		PolicySession: startPolicySession(t, tr, tpm2.TPMSEPolicy),
		Pcrs:          policySel(tpm2.TPMAlgSHA256, 0, 0, 1),
	}
	if _, err := policy.Execute(tr); err != nil {
		t.Fatal(err)
	}
	both := tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
		{HashAlg: tpm2.TPMAlgSHA256, Digest: make([]byte, 32)},
		{HashAlg: tpm2.TPMAlgSHA384, Digest: make([]byte, 48)},
	}}
	before := sequenceTestPCR16(t, tr)
	for _, cmd := range []tpm2.PCRExtend{
		{PCRHandle: tpm2.TPMHandle(16)},
		{PCRHandle: tpm2.TPMRHNull, Digests: both},
	} {
		if _, err := cmd.Execute(tr); err != nil {
			t.Fatal(err)
		}
		after := sequenceTestPCR16(t, tr)
		if after.PCRUpdateCounter != before.PCRUpdateCounter || !bytes.Equal(tpm2.Marshal(after.PCRValues), tpm2.Marshal(before.PCRValues)) {
			t.Fatal("no-op changed a measurement or its generation")
		}
		if _, err := policy.Execute(tr); err != nil {
			t.Fatalf("unchanged generation: %v", err)
		}
	}
	if _, err := (tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(16), Digests: both}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	after := sequenceTestPCR16(t, tr)
	if delta := after.PCRUpdateCounter - before.PCRUpdateCounter; delta != 2 {
		t.Errorf("two extensions advanced counter by %d", delta)
	}
	for i, old := range before.PCRValues.Digests {
		changed := !bytes.Equal(old.Buffer, after.PCRValues.Digests[i].Buffer)
		if changed != (i == 1 || i == 2) {
			t.Fatalf("wrong bank changed at position %d", i)
		}
	}
	if _, err := policy.Execute(tr); !errors.Is(err, tpm2.TPMRCPCRChanged) {
		t.Fatalf("changed generation: %v", err)
	}
}

func TestEmptyPolicyPCRTracksClear(t *testing.T) {
	tr := openBasicPlatform(t).Transport()
	cmd := tpm2.PolicyPCR{PolicySession: startPolicySession(t, tr, tpm2.TPMSEPolicy)}
	if _, err := cmd.Execute(tr); err != nil {
		t.Fatal(err)
	}
	got, err := (tpm2.PolicyGetDigest{PolicySession: cmd.PolicySession}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got.PolicyDigest.Buffer, make([]byte, 32)) {
		t.Fatal("empty selection must extend the policy digest")
	}
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := cmd.Execute(tr); !errors.Is(err, tpm2.TPMRCPCRChanged) {
		t.Fatalf("after Clear: %v", err)
	}
}
