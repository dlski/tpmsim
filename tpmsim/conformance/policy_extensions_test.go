package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/policy"
	"github.com/google/go-tpm/tpm2"
)

func extensionDevice(t *testing.T, profile tpmsim.Profile) *tpmsim.TPM {
	t.Helper()
	d, err := tpmsim.NewBuilder().Profile(profile).WithPolicyExtensions().Trace(20).With(
		tpmsim.WithVendor(tpmsim.Vendor{Manufacturer: "TEST"}), tpmsim.WithMaxSessions(16),
	).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestPolicyCapabilityExactEntry(t *testing.T) {
	tr := extensionDevice(t, tpmsim.DefaultProfile()).Transport()
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	const manufacturer = uint32(tpm2.TPMPTManufacturer)
	for _, tc := range []struct {
		name    string
		cap     tpm2.TPMCap
		prop    uint32
		offset  uint16
		op      tpm2.TPMEO
		operand []byte
		rc      uint32
	}{
		{"wrong manufacturer", 6, manufacturer, 4, tpm2.TPMEOEq, []byte("ACME"), 0x126},
		{"offset", 6, manufacturer, 9, tpm2.TPMEOEq, nil, 0x2c4},
		{"span", 6, manufacturer, 5, tpm2.TPMEOEq, []byte("TEST"), 0x1d5},
		{"invalid operation", 6, manufacturer, 4, 0xff, nil, 0x3c4},
		{"bank selection", tpm2.TPMCapPCRs, 0, 0, tpm2.TPMEONeq, nil, 0x4c4},
		{"unknown selector", 0xffff, 0, 0, tpm2.TPMEONeq, nil, 0x4c4},
		{"bad namespace", tpm2.TPMCapHandles, 0xfe000000, 0, tpm2.TPMEONeq, nil, 0x5cb},
		{"missing before next command", tpm2.TPMCapCommands, 0x123, 0, tpm2.TPMEOEq, nil, 0x126},
		{"missing unequal", tpm2.TPMCapCommands, 0x123, 0, tpm2.TPMEONeq, nil, 0},
		{"attribute word", tpm2.TPMCapCommands, 0x19b, 2, tpm2.TPMEOEq, []byte{1, 0x9b}, 0},
		{"hash", tpm2.TPMCapAlgs, 11, 0, tpm2.TPMEOEq, []byte{0, 11}, 0},
		{"tagged PCR property", tpm2.TPMCapPCRProperties, 19, 5, tpm2.TPMEOEq, []byte{0, 0, 0x70}, 0},
		{"unset owner policy", tpm2.TPMCapAuthPolicies, uint32(tpm2.TPMRHOwner), 4, tpm2.TPMEOEq, []byte{0, 16}, 0},
		{"retry", 6, manufacturer, 4, tpm2.TPMEOEq, []byte("TEST"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := policyDigest(t, tr, ps)
			err := policy.Capability(tr, ps, tc.cap, tc.prop, tc.offset, tc.op, tc.operand)
			wantPolicyRC(t, "PolicyCapability", err, tc.rc)
			want := before
			if tc.rc == 0 {
				var arg bytes.Buffer
				arg.Write(tc.operand)
				for _, field := range []any{tc.offset, tc.op, tc.cap, tc.prop} {
					if err := binary.Write(&arg, binary.BigEndian, field); err != nil {
						t.Fatal(err)
					}
				}
				h := sha256.Sum256(arg.Bytes())
				want = assertPolicyHash(before, policy.CCPolicyCapability, h[:])
			}
			if !bytes.Equal(policyDigest(t, tr, ps), want) {
				t.Fatal("unexpected policy digest")
			}
		})
	}
	trial := startPolicySession(t, tr, tpm2.TPMSETrial)
	if err := policy.Capability(tr, trial, 6, manufacturer, 4, tpm2.TPMEOEq, []byte("ACME")); err != nil {
		t.Fatal(err)
	}
}

func TestPolicyParametersAuthorization(t *testing.T) {
	tr := extensionDevice(t, tpmsim.DefaultProfile().WithPCRAuthGroup(16, 23)).Transport()
	data := []byte("measured")
	params := assertPolicyB2(data)
	hash := sha256.Sum256(append(binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCCPCREvent)), params...))
	trial := startPolicySession(t, tr, tpm2.TPMSETrial)
	if err := policy.Parameters(tr, trial, hash[:]); err != nil {
		t.Fatal(err)
	}
	if err := policy.SetPCRAuthPolicy(tr, nil, 16, tpm2.TPMAlgSHA256, policyDigest(t, tr, trial)); err != nil {
		t.Fatal(err)
	}
	for _, index := range []tpm2.TPMHandle{16, 23} {
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		wantPolicyRC(t, "short hash", policy.Parameters(tr, ps, hash[:31]), 0x1d5)
		if err := policy.Parameters(tr, ps, hash[:]); err != nil {
			t.Fatal(err)
		}
		before := policyDigest(t, tr, ps)
		wantPolicyRC(t, "repeat", policy.Parameters(tr, ps, hash[:]), uint32(tpm2.TPMRCCPHash))
		if rc := assertPolicyCPHashRC(t, tr, ps, hash[:]); rc != uint32(tpm2.TPMRCCPHash) {
			t.Fatalf("cpHash: %#x", rc)
		}
		saved, err := (tpm2.ContextSave{SaveHandle: ps}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		ps = restored.LoadedHandle
		handle := tpm2.AuthHandle{Handle: index, Auth: newRawPolicySession(ps, true, nil)}
		event := func(data []byte) error {
			_, err := (tpm2.PCREvent{PCRHandle: handle, EventData: tpm2.TPM2BEvent{Buffer: data}}).Execute(tr)
			return err
		}
		wantPolicyRC(t, "changed data", event([]byte("other")), 0x99d)
		_, err = (tpm2.PCRReset{PCRHandle: handle}).Execute(tr)
		wantPolicyRC(t, "changed command", err, 0x99d)
		if !bytes.Equal(before, policyDigest(t, tr, ps)) {
			t.Fatal("refusal changed policy")
		}
		if err := event(data); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(policyDigest(t, tr, ps), make([]byte, 32)) {
			t.Fatal("authorization did not reset the policy")
		}
		if err := policy.Parameters(tr, ps, hash[:]); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPolicyParametersExclusion(t *testing.T) {
	tr := extensionDevice(t, tpmsim.DefaultProfile()).Transport()
	hash := make([]byte, 32)
	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCPolicyCpHash, tpm2.TPMCCPolicyNameHash, tpm2.TPMCCPolicyTemplate} {
		for _, order := range [][2]tpm2.TPMCC{{cc, policy.CCPolicyParameters}, {policy.CCPolicyParameters, cc}} {
			ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
			if rc := rawPolicyRC(t, tr, order[0], ps, assertPolicyB2(hash)); rc != 0 {
				t.Fatalf("first %#x: %#x", uint32(order[0]), rc)
			}
			before := policyDigest(t, tr, ps)
			if rc := rawPolicyRC(t, tr, order[1], ps, assertPolicyB2(hash)); rc != uint32(tpm2.TPMRCCPHash) || !bytes.Equal(before, policyDigest(t, tr, ps)) {
				t.Fatalf("second %#x: %#x", uint32(order[1]), rc)
			}
			if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyRestart, ps, nil); rc != 0 {
				t.Fatalf("restart: %#x", rc)
			}
			if rc := rawPolicyRC(t, tr, order[1], ps, assertPolicyB2(hash)); rc != 0 {
				t.Fatalf("after restart: %#x", rc)
			}
		}
	}
}

func TestPolicyParametersBoundSession(t *testing.T) {
	tr := extensionDevice(t, tpmsim.DefaultProfile()).Transport()
	owner := tpm2.TPMRHOwner
	session, closeSession, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 16,
		tpm2.Bound(owner, tpm2.HandleName(owner), nil))
	if err != nil {
		t.Fatal(err)
	}
	defer closeSession()
	ps := session.Handle()
	before := policyDigest(t, tr, ps)
	wantPolicyRC(t, "bound session", policy.Parameters(tr, ps, make([]byte, 32)), uint32(tpm2.TPMRCCPHash))
	if !bytes.Equal(before, policyDigest(t, tr, ps)) {
		t.Fatal("refusal changed the policy")
	}
}
