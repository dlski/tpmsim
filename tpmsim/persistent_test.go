package tpmsim

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestPersistentImage(t *testing.T) {
	s := evictTestOpen(t)
	const h, target tpm2.TPMHandle = 0x80000000, 0x81000011
	o := evictTestObject(t, s, h, testImageSealedObject(t))
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(target), 0)
	before, err := s.Snapshot()
	if err != nil || len(before.Persistent.Objects) != 1 || len(before.Startup.Objects) != 1 {
		t.Fatalf("expected one object in each namespace: %v", err)
	}
	before.Persistent.Objects[0].Name[0] ^= 1
	if bytes.Equal(o.Name, before.Persistent.Objects[0].Name) || bytes.Equal(s.device.persistent[target].Name, before.Persistent.Objects[0].Name) {
		t.Fatal("snapshot changed device")
	}
	for _, start := range []func() error{s.Reset, s.Restart} {
		if err := start(); err != nil {
			t.Fatal(err)
		}
		if s.startup.objects.count() != 0 || s.device.persistent[target] == nil {
			t.Fatal("start lost the persistent key or kept a transient")
		}
	}
	data, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(WithState(data)); !errors.Is(err, ErrState) {
		t.Fatalf("default device accepted persistent image: %v", err)
	}
	b := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).With(WithState(data)).Inspect()
	restored, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	view, err := restored.Snapshot()
	if err != nil || len(view.Persistent.Objects) != 1 || view.Persistent.Objects[0].Lifetime == 0 || !bytes.Equal(view.Persistent.Objects[0].Name, o.Name) {
		t.Fatalf("restored observation: %v", err)
	}
	tr := restored.Transport()
	if _, err := (tpm2.FlushContext{FlushHandle: target}).Execute(tr); err == nil {
		t.Fatal("flush removed a persistent object")
	}
	item := tpm2.AuthHandle{Handle: target, Name: tpm2.TPM2BName{Buffer: o.Name}, Auth: tpm2.PasswordAuth(o.Auth)}
	r, err := (tpm2.Unseal{ItemHandle: item}).Execute(tr)
	if err != nil || !bytes.Equal(r.OutData.Buffer, o.sealed) {
		t.Fatalf("restored sealed data: %v", err)
	}
	img, err := decodeImage(data)
	if err != nil {
		t.Fatal(err)
	}
	img.Objects = append(img.Objects, img.Objects[0])
	tmp := &TPM{profile: DefaultProfile().WithPlatformCommands()}
	if err := tmp.restorePersistent(img); !errors.Is(err, ErrState) {
		t.Fatalf("duplicate handle: %v", err)
	}
}
