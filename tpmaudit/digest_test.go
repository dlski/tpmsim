package tpmaudit

import (
	"testing"

	"github.com/dlski/tpmsim/tpmaudit/internal/enrollment"
	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/google/go-tpm/tpm2"
)

func TestDigestRefusalAndRetry(t *testing.T) {
	d, err := tpmsim.NewBuilder().WithDigestCommands().Trace(32).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	ak, err := enrollment.CreatePrimary(tr, enrollment.AKTemplate())
	if err != nil {
		t.Fatal(err)
	}
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	hash := tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: make([]byte, 1025)}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHLockout}
	if _, err := hash.Execute(tr); err == nil {
		t.Fatal("accepted oversized hash input")
	}
	message := []byte("private-hash-input-marker")
	hash.Data.Buffer = message
	if _, err := hash.Execute(tr); err == nil {
		t.Fatal("accepted lockout hierarchy")
	}
	hash.Hierarchy = tpm2.TPMRHOwner
	h, err := hash.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	sum := h.OutHash.Buffer
	if _, err := digest.Sign(tr, key, nil, sum, nil); err == nil {
		t.Fatal("accepted missing ticket")
	}
	sig, err := digest.Sign(tr, key, nil, sum, &h.Validation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := digest.Verify(tr, key, make([]byte, len(sum)), *sig); err == nil {
		t.Fatal("accepted wrong digest")
	}
	ticket, err := digest.Verify(tr, key, sum, *sig)
	if err != nil {
		t.Fatal(err)
	}

	viewer := Handler(d)
	events := readView(t, viewer, 200).Events
	want := []struct{ name, clause, rc, hint string }{
		{"TPM2_Hash", "15.4", "0x000001D5", "TPM_PT_INPUT_BUFFER"},
		{"TPM2_Hash", "15.4", "0x000003C4", "hierarchy"},
		{"TPM2_Hash", "15.4", "0x00000000", ""},
		{"TPM2_SignDigest", "20.7", "0x000003E0", "SequenceComplete"},
		{"TPM2_SignDigest", "20.7", "0x00000000", ""},
		{"TPM2_VerifyDigestSignature", "20.4", "0x000003DB", "signature"},
		{"TPM2_VerifyDigestSignature", "20.4", "0x00000000", ""},
	}
	if len(events) < len(want) {
		t.Fatalf("got %d events", len(events))
	}
	for i, ev := range events[len(events)-len(want):] {
		w := want[i]
		if ev.Name != w.name || ev.Reference == nil || ev.Reference.Clause != w.clause || ev.RC != w.rc || ev.Failed != (w.hint != "") {
			t.Fatalf("event %d: %+v", i, ev)
		}
		if ev.Failed {
			requireContains(t, w.name, ev.Reason, w.hint)
		}
	}
	for _, path := range []string{"/audit/capture", "/supervisor", "/commands"} {
		res := serve(t, viewer, "GET", path)
		if res.Code != 200 {
			t.Fatalf("%s returned %d", path, res.Code)
		}
		requireRedacted(t, path, res.Body.Bytes(), message, sum, h.Validation.Digest.Buffer, ticket.HMAC, tpm2.Marshal(*sig))
	}
}
