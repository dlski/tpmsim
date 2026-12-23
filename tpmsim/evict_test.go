package tpmsim

import (
	"bytes"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

func evictTestOpen(t *testing.T) *TPM {
	t.Helper()
	s, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).Trace(32).
		With(WithSeed([]byte("evict-test"))).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func evictTestObject(t *testing.T, s *TPM, h tpm2.TPMHandle, o *object) *object {
	t.Helper()
	o.Handle = h
	o.Lifetime = s.obs.assignLifetime()
	s.startup.objects.install(h, o)
	return o
}

func evictTestParam(h tpm2.TPMHandle, extra ...byte) []byte {
	var w wire.Writer
	w.U32(uint32(h))
	w.Raw(extra)
	return w.Bytes()
}

func evictTestCall(s *TPM, auth, obj tpm2.TPMHandle, params []byte) tpm2.TPMRC {
	c := &cmdCtx{cc: tpm2.TPMCCEvictControl, handles: []tpm2.TPMHandle{auth, obj},
		p: wire.NewReader(params), params: params}
	_, _, err := cmdEvictControl(s, c)
	if err == nil {
		return 0
	}
	return rcOf(err)
}

func evictTestWant(t *testing.T, s *TPM, auth, obj tpm2.TPMHandle, params []byte, want tpm2.TPMRC) {
	t.Helper()
	if got := evictTestCall(s, auth, obj, params); got != want {
		t.Fatalf("rc=0x%x, want 0x%x", uint32(got), uint32(want))
	}
}

func TestEvictControlRefusals(t *testing.T) {
	s := evictTestOpen(t)
	const h tpm2.TPMHandle = 0x80000000
	o := evictTestObject(t, s, h, testImageKeyObject(t))
	ownerTarget := evictTestParam(0x81000000)

	evictTestWant(t, s, tpm2.TPMRHEndorsement, h, ownerTarget, rcOf(wire.HandleError(tpm2.TPMRCHandle, 1)))
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(0x82000000), rcOf(wire.ParamError(tpm2.TPMRCValue, 1)))
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(0x81800000), rcOf(wire.ParamError(tpm2.TPMRCRange, 1)))
	evictTestWant(t, s, tpm2.TPMRHPlatform, h, ownerTarget, rcOf(wire.HandleError(tpm2.TPMRCHierarchy, 2)))
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(0x81000000, 0), tpm2.TPMRCCommandSize)
	evictTestWant(t, s, tpm2.TPMRHOwner, h, []byte{0x81}, tpm2.TPMRCCommandSize)

	o.Hierarchy = tpm2.TPMRHPlatform
	evictTestWant(t, s, tpm2.TPMRHOwner, h, ownerTarget, rcOf(wire.HandleError(tpm2.TPMRCHierarchy, 2)))
	o.Hierarchy = tpm2.TPMRHNull
	evictTestWant(t, s, tpm2.TPMRHPlatform, h, evictTestParam(0x81800000), rcOf(wire.HandleError(tpm2.TPMRCAttributes, 2)))
	o.Hierarchy = tpm2.TPMRHOwner
	o.Public.ObjectAttributes.STClear = true
	evictTestWant(t, s, tpm2.TPMRHOwner, h, ownerTarget, rcOf(wire.HandleError(tpm2.TPMRCAttributes, 2)))
	o.Public.ObjectAttributes.STClear = false
	o.Priv = nil
	evictTestWant(t, s, tpm2.TPMRHOwner, h, ownerTarget, rcOf(wire.HandleError(tpm2.TPMRCAttributes, 2)))
}

func TestEvictControlPersistAndEvict(t *testing.T) {
	s := evictTestOpen(t)
	const h, target tpm2.TPMHandle = 0x80000000, 0x81000020
	o := evictTestObject(t, s, h, testImageKeyObject(t))
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(target), 0)
	p := s.device.persistent[target]
	if p == nil || p == o || p.Handle != target || p.Lifetime == 0 || p.Lifetime == o.Lifetime ||
		!bytes.Equal(p.Name, o.Name) || !bytes.Equal(p.QualifiedName, o.QualifiedName) ||
		!bytes.Equal(p.Auth, o.Auth) || p.Priv == nil {
		t.Fatalf("persistent copy is not an independent metadata copy: %+v", p)
	}
	if s.startup.objects.lookup(h) != o {
		t.Fatal("persisting flushed the transient object")
	}
	evictTestWant(t, s, tpm2.TPMRHOwner, target, evictTestParam(0x81000021), rcOf(wire.HandleError(tpm2.TPMRCHandle, 2)))
	platform := evictTestObject(t, s, 0x80000002, testImageKeyObject(t))
	platform.Hierarchy = tpm2.TPMRHPlatform
	evictTestWant(t, s, tpm2.TPMRHPlatform, platform.Handle, evictTestParam(0x81800000), 0)
	evictTestWant(t, s, tpm2.TPMRHOwner, 0x81800000, evictTestParam(0x81800000), rcOf(wire.HandleError(tpm2.TPMRCHierarchy, 2)))
	evictTestWant(t, s, tpm2.TPMRHPlatform, target, evictTestParam(target), 0)
	if _, ok := s.device.persistent[target]; ok {
		t.Fatal("platform did not evict owner persistent object")
	}
	const sh, st tpm2.TPMHandle = 0x80000001, 0x81000030
	sealed := evictTestObject(t, s, sh, testImageSealedObject(t))
	evictTestWant(t, s, tpm2.TPMRHOwner, sh, evictTestParam(st), 0)
	if got := s.device.persistent[st]; got == nil || got.Priv != nil || !bytes.Equal(got.sealed, sealed.sealed) {
		t.Fatalf("sealed object did not persist: %+v", got)
	}
}

func TestEvictControlLimits(t *testing.T) {
	s := evictTestOpen(t)
	const h, occupied tpm2.TPMHandle = 0x80000000, 0x81000010
	evictTestObject(t, s, h, testImageKeyObject(t))
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(occupied), 0)
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(occupied), tpm2.TPMRCNVDefined)

	var first tpm2.TPMHandle
	for i := 0; len(s.device.persistent) < maxPersistentObjects; i++ {
		ph := tpm2.TPMHandle(0x81002000 + i)
		if i == 0 {
			first = ph
		}
		evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(ph), 0)
	}
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(occupied), tpm2.TPMRCNVDefined)
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(0x81000020), tpm2.TPMRCNVSpace)
	delete(s.device.persistent, first)
	evictTestWant(t, s, tpm2.TPMRHOwner, h, evictTestParam(0x81000020), 0)

}
