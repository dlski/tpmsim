package tpmsim

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestContextAcrossResume(t *testing.T) {
	s := evictTestOpen(t)
	tr := s.Transport()
	ps, err := s.addSession(tpm2.TPMSEPolicy, tpm2.TPMAlgSHA256, make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	cycle := func(mode tpm2.TPMSU) tpm2.ContextLoad {
		t.Helper()
		saved, err := (tpm2.ContextSave{SaveHandle: ps.Handle}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		load := tpm2.ContextLoad{Context: saved.Context}
		if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUState}).Execute(tr); err != nil {
			t.Fatal(err)
		}
		if _, err := load.Execute(tr); !errors.Is(err, tpm2.TPMRCInitialize) {
			t.Fatalf("command while powered down: %v", err)
		}
		if _, err := (tpm2.Startup{StartupType: mode}).Execute(tr); err != nil {
			t.Fatal(err)
		}
		return load
	}
	load := cycle(tpm2.TPMSUState)
	if _, err := load.Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := load.Execute(tr); !errors.Is(err, tpm2.TPMRCHandle) {
		t.Fatalf("session replay: %v", err)
	}
	if _, err := cycle(tpm2.TPMSUClear).Execute(tr); err != nil {
		t.Fatalf("restart: %v", err)
	}
	saved, err := (tpm2.ContextSave{SaveHandle: ps.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr); !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("stale epoch: %v", err)
	}
}

func TestClearOwnership(t *testing.T) {
	s := evictTestOpen(t)
	tr := s.Transport()
	o := evictTestObject(t, s, 0x80000000, testImageSealedObject(t))
	old, err := (tpm2.ContextSave{SaveHandle: o.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	owner, ek := bytes.Clone(s.device.seeds.Owner), bytes.Clone(s.device.seeds.Endorsement)
	counter := s.startup.pcr.counter
	cmd := tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}
	s.device.hier.DisableClear = true
	if _, err := cmd.Execute(tr); !errors.Is(err, tpm2.TPMRCDisabled) {
		t.Fatalf("disabled: %v", err)
	}
	s.device.hier.DisableClear = false
	rng := s.cfg.rand
	s.cfg.rand = bytes.NewReader(make([]byte, len(owner)))
	if _, err := cmd.Execute(tr); !errors.Is(err, tpm2.TPMRCFailure) {
		t.Fatalf("partial draw: %v", err)
	}
	if !bytes.Equal(owner, s.device.seeds.Owner) || s.startup.objects.lookup(o.Handle) != o || counter != s.startup.pcr.counter {
		t.Fatal("failed Clear mutated ownership")
	}
	s.cfg.rand = rng
	if _, err := cmd.Execute(tr); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(owner, s.device.seeds.Owner) || !bytes.Equal(ek, s.device.seeds.Endorsement) || s.startup.objects.lookup(o.Handle) != nil || counter+1 != s.startup.pcr.counter {
		t.Fatal("wrong ownership boundary")
	}
	for _, e := range s.device.eks {
		if s.device.nv.lookup(e.Index) == nil {
			t.Fatal("endorsement certificate lost")
		}
	}
	if _, err := (tpm2.ContextLoad{Context: old.Context}).Execute(tr); !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("previous owner: %v", err)
	}
}
