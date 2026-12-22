package tpmsim

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestContextSessionLifetime(t *testing.T) {
	s := evictTestOpen(t)
	s.cfg.maxSessions = 1
	tr := s.Transport()
	open := func() *session {
		t.Helper()
		ps, err := s.addSession(tpm2.TPMSEPolicy, tpm2.TPMAlgSHA256, []byte("nonce"))
		if err != nil {
			t.Fatal(err)
		}
		return ps
	}
	ps := open()
	ps.startedMS, ps.deadlineMS, ps.Command, ps.PCRCounter = 11, 41, tpm2.TPMCCUnseal, 8
	ps.CPHash = bytes.Repeat([]byte{9}, 32)
	saved, err := (tpm2.ContextSave{SaveHandle: ps.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	other := open()
	load := tpm2.ContextLoad{Context: saved.Context}
	if _, err := load.Execute(tr); !errors.Is(err, tpm2.TPMRCSessionMemory) {
		t.Fatalf("full: %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: other.Handle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := load.Execute(tr); err != nil {
		t.Fatal(err)
	}
	got := s.startup.sessions.lookup(ps.Handle)
	if got == nil || got.Lifetime == ps.Lifetime || got.startedMS != 11 || got.deadlineMS != 41 || got.PCRCounter != 8 || got.Command != tpm2.TPMCCUnseal || !bytes.Equal(got.CPHash, ps.CPHash) || !bytes.Equal(got.NonceTPM, ps.NonceTPM) {
		t.Fatal("session metadata lost or observation lifetime reused")
	}
	// Saving again must never re-enable a previous version of this session.
	current, err := (tpm2.ContextSave{SaveHandle: ps.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := load.Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("old version: %v", err)
	}
	if _, err := (tpm2.ContextLoad{Context: current.Context}).Execute(tr); err != nil {
		t.Fatal(err)
	}
}

func TestContextObjectLifetime(t *testing.T) {
	s := evictTestOpen(t)
	s.cfg.maxObjects = 1
	tr := s.Transport()
	o := evictTestObject(t, s, 0x80000000, testImageSealedObject(t))
	rsp, err := (tpm2.ContextSave{SaveHandle: o.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rsp.Context.ContextBlob.Buffer, o.sealed) {
		t.Fatal("context contains plaintext")
	}
	load := tpm2.ContextLoad{Context: rsp.Context}
	if _, err := load.Execute(tr); !errors.Is(err, tpm2.TPMRCObjectMemory) {
		t.Fatalf("full: %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: o.Handle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := load.Execute(tr); err != nil {
		t.Fatal(err)
	}
	got := s.startup.objects.lookup(o.Handle)
	if got == nil || got.Lifetime == o.Lifetime || !bytes.Equal(got.sealed, o.sealed) || !bytes.Equal(got.Auth, o.Auth) {
		t.Fatal("wrong context or reused lifetime")
	}
	another := evictTestOpen(t)
	if _, err := load.Execute(another.Transport()); !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("cross-device restore: %v", err)
	}
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := load.Execute(tr); !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("after reset: %v", err)
	}
}

func TestContextGap(t *testing.T) {
	s := evictTestOpen(t)
	tr := s.Transport()
	first, err := s.addSession(tpm2.TPMSETrial, tpm2.TPMAlgSHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.ContextSave{SaveHandle: first.Handle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	other, err := s.addSession(tpm2.TPMSETrial, tpm2.TPMAlgSHA256, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.startup.contexts.sessionSeq += contextGapMax
	save := tpm2.ContextSave{SaveHandle: other.Handle}
	if _, err := save.Execute(tr); !errors.Is(err, tpm2.TPMRCContextGap) {
		t.Fatal("gap not enforced", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: first.Handle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := save.Execute(tr); err != nil {
		t.Fatalf("retry after closing oldest session: %v", err)
	}
}
