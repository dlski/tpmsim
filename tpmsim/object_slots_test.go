package tpmsim

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func objectSlotsTestOpen(t *testing.T, max int, seed string, opts ...Option) *TPM {
	t.Helper()
	all := append([]Option{WithSeed([]byte(seed)), WithMaxObjects(max)}, opts...)
	s, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).Inspect().With(all...).Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func objectSlotsTestSnapshot(t *testing.T, s *TPM) inspect.Snapshot {
	t.Helper()
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	return snap
}

func objectSlotsTestFind(t *testing.T, snap inspect.Snapshot, handle tpm2.TPMHandle, persistent bool) inspect.Object {
	t.Helper()
	objects := snap.Startup.Objects
	if persistent {
		objects = snap.Persistent.Objects
	}
	for _, o := range objects {
		if o.Handle == uint32(handle) {
			return o
		}
	}
	t.Fatalf("handle %#x not found (persistent=%v): %+v", uint32(handle), persistent, objects)
	return inspect.Object{}
}

func objectSlotsTestCreatePrimary(t *testing.T, s *TPM) *tpm2.CreatePrimaryResponse {
	t.Helper()
	rsp, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	return rsp
}

func TestObjectSlotsSharedCapacityAndLifetimes(t *testing.T) {
	s := objectSlotsTestOpen(t, 2, "object-slots-shared")
	tr := s.Transport()

	key := objectSlotsTestCreatePrimary(t, s)
	if key.ObjectHandle != 0x80000000 {
		t.Fatalf("key handle = %#x, want 0x80000000", uint32(key.ObjectHandle))
	}
	seq, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart: %v", err)
	}
	if seq.SequenceHandle != 0x80000001 {
		t.Fatalf("sequence handle = %#x, want 0x80000001", uint32(seq.SequenceHandle))
	}
	if _, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr); !errors.Is(err, tpm2.TPMRCObjectMemory) {
		t.Fatalf("full key capacity: %v, want TPM_RC_OBJECT_MEMORY", err)
	}
	if _, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA256}).Execute(tr); !errors.Is(err, tpm2.TPMRCObjectMemory) {
		t.Fatalf("full sequence capacity: %v, want TPM_RC_OBJECT_MEMORY", err)
	}
	snap := objectSlotsTestSnapshot(t, s)
	if len(snap.Startup.Objects) != 2 {
		t.Fatalf("objects after full refusals = %d, want 2", len(snap.Startup.Objects))
	}
	keyObject := objectSlotsTestFind(t, snap, key.ObjectHandle, false)
	seqObject := objectSlotsTestFind(t, snap, seq.SequenceHandle, false)
	if keyObject.Lifetime == 0 || seqObject.Lifetime == 0 || keyObject.Lifetime == seqObject.Lifetime {
		t.Fatalf("shared slot lifetimes not independent: key=%d seq=%d", keyObject.Lifetime, seqObject.Lifetime)
	}

	if _, err := (tpm2.FlushContext{FlushHandle: key.ObjectHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	snap = objectSlotsTestSnapshot(t, s)
	if _, ok := objectSlotsTestTryFind(snap, key.ObjectHandle); ok {
		t.Fatal("flushed key still present")
	}
	if got, ok := objectSlotsTestTryFind(snap, seq.SequenceHandle); !ok || got.Lifetime != seqObject.Lifetime {
		t.Fatalf("flushing key changed sequence lifetime: %+v", got)
	}
	reused := objectSlotsTestCreatePrimary(t, s)
	if reused.ObjectHandle != key.ObjectHandle {
		t.Fatalf("reused key handle = %#x, want %#x", uint32(reused.ObjectHandle), uint32(key.ObjectHandle))
	}
	snap = objectSlotsTestSnapshot(t, s)
	reusedObject := objectSlotsTestFind(t, snap, reused.ObjectHandle, false)
	if reusedObject.Lifetime <= keyObject.Lifetime || reusedObject.Lifetime == seqObject.Lifetime {
		t.Fatalf("reused key lifetime = %d, old key=%d seq=%d", reusedObject.Lifetime, keyObject.Lifetime, seqObject.Lifetime)
	}
	if got := objectSlotsTestFind(t, snap, seq.SequenceHandle, false); got.Lifetime != seqObject.Lifetime {
		t.Fatalf("reusing key slot changed sequence lifetime: %d != %d", got.Lifetime, seqObject.Lifetime)
	}

	if _, err := (tpm2.FlushContext{FlushHandle: seq.SequenceHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	nextSeq, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart after reuse: %v", err)
	}
	if nextSeq.SequenceHandle != seq.SequenceHandle {
		t.Fatalf("reused sequence handle = %#x, want %#x", uint32(nextSeq.SequenceHandle), uint32(seq.SequenceHandle))
	}
	snap = objectSlotsTestSnapshot(t, s)
	if got := objectSlotsTestFind(t, snap, nextSeq.SequenceHandle, false); got.Lifetime <= seqObject.Lifetime {
		t.Fatalf("reused sequence lifetime = %d, old=%d", got.Lifetime, seqObject.Lifetime)
	}
}

func objectSlotsTestTryFind(snap inspect.Snapshot, handle tpm2.TPMHandle) (inspect.Object, bool) {
	for _, o := range snap.Startup.Objects {
		if o.Handle == uint32(handle) {
			return o, true
		}
	}
	return inspect.Object{}, false
}

func TestObjectSlotsFailedLoadContextAndReuse(t *testing.T) {
	s := objectSlotsTestOpen(t, 2, "object-slots-load-context")
	tr := s.Transport()
	parent := objectSlotsTestCreatePrimary(t, s)
	parentHandle := tpm2.NamedHandle{Handle: parent.ObjectHandle, Name: parent.Name}

	child, err := (tpm2.Create{
		ParentHandle: parentHandle,
		InPublic:     tpm2.New2B(tpm2.ECCSRKTemplate),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	damaged := child.OutPrivate
	damaged.Buffer = bytes.Clone(child.OutPrivate.Buffer)
	damaged.Buffer[len(damaged.Buffer)-1] ^= 1
	if _, err := (tpm2.Load{ParentHandle: parentHandle, InPrivate: damaged, InPublic: child.OutPublic}).Execute(tr); !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("damaged Load: %v, want TPM_RC_INTEGRITY", err)
	}
	snap := objectSlotsTestSnapshot(t, s)
	if len(snap.Startup.Objects) != 1 {
		t.Fatalf("failed Load changed slot membership: %+v", snap.Startup.Objects)
	}

	seq, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart after failed Load: %v", err)
	}
	if seq.SequenceHandle != 0x80000001 {
		t.Fatalf("failed Load consumed slot: sequence handle %#x", uint32(seq.SequenceHandle))
	}
	seqLife := objectSlotsTestFind(t, objectSlotsTestSnapshot(t, s), seq.SequenceHandle, false).Lifetime

	saved, err := (tpm2.ContextSave{SaveHandle: seq.SequenceHandle}).Execute(tr)
	if err != nil {
		t.Fatalf("ContextSave(sequence): %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: seq.SequenceHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	loaded, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr)
	if err != nil {
		t.Fatalf("ContextLoad(sequence): %v", err)
	}
	if loaded.LoadedHandle != seq.SequenceHandle {
		t.Fatalf("restored sequence handle = %#x, want %#x", uint32(loaded.LoadedHandle), uint32(seq.SequenceHandle))
	}
	restored := objectSlotsTestFind(t, objectSlotsTestSnapshot(t, s), loaded.LoadedHandle, false)
	if restored.Lifetime <= seqLife {
		t.Fatalf("restored sequence lifetime = %d, old=%d", restored.Lifetime, seqLife)
	}
	if got := objectSlotsTestFind(t, objectSlotsTestSnapshot(t, s), parent.ObjectHandle, false); got.Lifetime == restored.Lifetime {
		t.Fatalf("key and restored sequence share lifetime %d", got.Lifetime)
	}
}

func TestObjectSlotsPersistentSeparateFromTransient(t *testing.T) {
	s := objectSlotsTestOpen(t, 1, "object-slots-persistent")
	tr := s.Transport()
	key := objectSlotsTestCreatePrimary(t, s)
	const persistentHandle = tpm2.TPMHandle(0x81000001)
	if _, err := (tpm2.EvictControl{
		Auth:             tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		ObjectHandle:     tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
		PersistentHandle: persistentHandle,
	}).Execute(tr); err != nil {
		t.Fatalf("EvictControl: %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: key.ObjectHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	snap := objectSlotsTestSnapshot(t, s)
	if len(snap.Startup.Objects) != 0 || len(snap.Persistent.Objects) != 1 {
		t.Fatalf("after persist: startup=%d persistent=%d", len(snap.Startup.Objects), len(snap.Persistent.Objects))
	}
	persistentObj := objectSlotsTestFind(t, snap, persistentHandle, true)
	if persistentObj.Lifetime == 0 {
		t.Fatal("persistent object missing observation lifetime")
	}

	// A full transient namespace has one free slot even with a persistent object.
	seq, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart with persistent object: %v", err)
	}
	if seq.SequenceHandle != 0x80000000 {
		t.Fatalf("transient handle = %#x, want 0x80000000", uint32(seq.SequenceHandle))
	}
	snap = objectSlotsTestSnapshot(t, s)
	if len(snap.Startup.Objects) != 1 || len(snap.Persistent.Objects) != 1 {
		t.Fatalf("shared namespace counts: startup=%d persistent=%d", len(snap.Startup.Objects), len(snap.Persistent.Objects))
	}

	image, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	re := objectSlotsTestOpen(t, 1, "object-slots-persistent-reopen", WithState(image))
	reSnap := objectSlotsTestSnapshot(t, re)
	if len(reSnap.Startup.Objects) != 0 || len(reSnap.Persistent.Objects) != 1 {
		t.Fatalf("after reopen: startup=%d persistent=%d", len(reSnap.Startup.Objects), len(reSnap.Persistent.Objects))
	}
	rePersistent := objectSlotsTestFind(t, reSnap, persistentHandle, true)
	if rePersistent.Lifetime == 0 || rePersistent.Lifetime == persistentObj.Lifetime {
		t.Fatalf("reopened persistent lifetime = %d, old=%d", rePersistent.Lifetime, persistentObj.Lifetime)
	}
	reKey := objectSlotsTestCreatePrimary(t, re)
	if reKey.ObjectHandle != 0x80000000 {
		t.Fatalf("transient handle after reopen = %#x, want 0x80000000", uint32(reKey.ObjectHandle))
	}
}

func TestObjectSlotsOwner(t *testing.T) {
	slots := newObjectSlots()
	if slots.count() != 0 || slots.lookup(0x80000000) != nil {
		t.Fatal("new slots not empty")
	}
	h0, ok := slots.allocate(2)
	if !ok || h0 != 0x80000000 {
		t.Fatalf("first allocate = %#x, %v", uint32(h0), ok)
	}
	key := &object{Handle: h0, Lifetime: 11, Hierarchy: tpm2.TPMRHOwner}
	slots.install(h0, key)
	h1, ok := slots.allocate(2)
	if !ok || h1 != 0x80000001 {
		t.Fatalf("second allocate = %#x, %v", uint32(h1), ok)
	}
	seq := &object{Handle: h1, Lifetime: 12, sequence: &sequenceState{}}
	slots.install(h1, seq)
	if h, ok := slots.allocate(2); ok || h != 0 {
		t.Fatalf("full allocate = %#x, %v", uint32(h), ok)
	}
	if slots.lookup(h0) != key || slots.count() != 2 {
		t.Fatal("installed membership mismatch")
	}
	if removed := slots.remove(h0); removed != key || removed.Lifetime != 11 || slots.lookup(h0) != nil {
		t.Fatalf("remove did not return the old installation: %+v", removed)
	}

	other := &object{Handle: h0, Lifetime: 13, Hierarchy: tpm2.TPMRHOwner}
	slots.install(h0, other)
	var visited []*object
	for removed := range slots.removeWhere(func(*object) bool { return true }) {
		if slots.lookup(removed.Handle) != nil {
			t.Fatal("removeWhere observed an object still in membership")
		}
		visited = append(visited, removed)
	}
	if len(visited) != 2 || slots.count() != 0 {
		t.Fatalf("removeWhere visited %d objects, remaining %d", len(visited), slots.count())
	}
	var seenOther, seenSeq bool
	for _, o := range visited {
		if o == other && o.Lifetime == 13 {
			seenOther = true
		}
		if o == seq && o.Lifetime == 12 {
			seenSeq = true
		}
	}
	if !seenOther || !seenSeq {
		t.Fatal("removeWhere lost removed resources or lifetimes")
	}
}
