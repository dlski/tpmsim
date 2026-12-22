package tpmsim

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func sessionSlotsTestOpen(t *testing.T) *TPM {
	t.Helper()
	s, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).
		With(WithSeed([]byte("session-slots-transitions"))).Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func readTestTPMProperty(t *testing.T, tr transport.TPM, id tpm2.TPMPT) uint32 {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(id),
		PropertyCount: 1,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(%#x): %v", uint32(id), err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil || len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != id {
		t.Fatalf("property %#x: %+v, %v", uint32(id), props, err)
	}
	return props.TPMProperty[0].Value
}

func sessionSlotsTestHandles(t *testing.T, tr transport.TPM, namespace uint32) map[tpm2.TPMHandle]bool {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapHandles,
		Property:      namespace,
		PropertyCount: 64,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability handles(%#x): %v", namespace, err)
	}
	list, err := rsp.CapabilityData.Data.Handles()
	if err != nil {
		t.Fatalf("decode handles(%#x): %v", namespace, err)
	}
	out := make(map[tpm2.TPMHandle]bool, len(list.Handle))
	for _, h := range list.Handle {
		out[h] = true
	}
	return out
}

func sessionSlotsTestCounts(t *testing.T, s *TPM, loaded, active uint32) {
	t.Helper()
	tr := s.Transport()
	if got := readTestTPMProperty(t, tr, tpm2.TPMPTHRLoaded); got != loaded {
		t.Fatalf("loaded sessions = %d, want %d", got, loaded)
	}
	if got := readTestTPMProperty(t, tr, tpm2.TPMPTHRActive); got != active {
		t.Fatalf("active sessions = %d, want %d", got, active)
	}
}

func sessionSlotsTestStart(t *testing.T, tr transport.TPM, typ tpm2.TPMSE) tpm2.TPMHandle {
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

func TestSessionSlotsTransitions(t *testing.T) {
	s := sessionSlotsTestOpen(t)
	tr := s.Transport()

	sessionSlotsTestCounts(t, s, 0, 0)
	if got := sessionSlotsTestHandles(t, tr, 0x02000000); len(got) != 0 {
		t.Fatalf("initial loaded handles = %v", got)
	}

	policy := sessionSlotsTestStart(t, tr, tpm2.TPMSEPolicy)
	hm := sessionSlotsTestStart(t, tr, tpm2.TPMSEHMAC)
	if policy != 0x03000000 || hm != 0x02000001 {
		t.Fatalf("mixed handles = %#x/%#x", uint32(policy), uint32(hm))
	}
	sessionSlotsTestCounts(t, s, 2, 2)
	loaded := sessionSlotsTestHandles(t, tr, 0x02000000)
	if !loaded[policy] || !loaded[hm] || len(loaded) != 2 {
		t.Fatalf("mixed loaded handles = %v", loaded)
	}

	saved, err := (tpm2.ContextSave{SaveHandle: hm}).Execute(tr)
	if err != nil {
		t.Fatalf("ContextSave: %v", err)
	}
	sessionSlotsTestCounts(t, s, 1, 2)
	loaded = sessionSlotsTestHandles(t, tr, 0x02000000)
	if loaded[hm] || !loaded[policy] || len(loaded) != 1 {
		t.Fatalf("loaded handles after save = %v", loaded)
	}
	savedHandles := sessionSlotsTestHandles(t, tr, 0x03000000)
	if !savedHandles[hm] || len(savedHandles) != 1 {
		t.Fatalf("saved reserved handles = %v", savedHandles)
	}

	// A saved reservation blocks its slot in both session namespaces.
	hm2 := sessionSlotsTestStart(t, tr, tpm2.TPMSEHMAC)
	if hm2 != 0x02000002 {
		t.Fatalf("handle after saved reservation = %#x, want 0x02000002", uint32(hm2))
	}
	sessionSlotsTestCounts(t, s, 2, 3)
	trial := sessionSlotsTestStart(t, tr, tpm2.TPMSETrial)
	if trial != 0x03000003 {
		t.Fatalf("trial handle = %#x, want 0x03000003", uint32(trial))
	}
	sessionSlotsTestCounts(t, s, 3, 4)

	// Loaded capacity refuses another session without changing slots.
	if _, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x11}, 32)},
		SessionType: tpm2.TPMSEHMAC,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCSessionMemory) {
		t.Fatalf("full session memory: %v", err)
	}
	sessionSlotsTestCounts(t, s, 3, 4)

	// A trial session cannot be used for audit.
	if err := s.checkSessionLayout(&cmdCtx{
		cc:       tpm2.TPMCCGetRandom,
		spec:     commands[tpm2.TPMCCGetRandom],
		sessions: []authSession{{handle: trial, attrs: auditAttr}},
	}); err == nil || rcOf(err) != tpm2.TPMRCAttributes+0x900 {
		t.Fatalf("trial audit session: %v", err)
	}
	sessionSlotsTestCounts(t, s, 3, 4)

	// A failed authorization leaves loaded and active membership unchanged.
	if err := s.authorize(&cmdCtx{
		cc:       tpm2.TPMCCDictionaryAttackLockReset,
		spec:     commands[tpm2.TPMCCDictionaryAttackLockReset],
		handles:  []tpm2.TPMHandle{tpm2.TPMRHOwner},
		sessions: []authSession{{handle: tpm2.TPMRSPW, auth: []byte("wrong")}},
	}); err == nil {
		t.Fatal("wrong authorization unexpectedly succeeded")
	}
	sessionSlotsTestCounts(t, s, 3, 4)

	// A nonce draw failure leaves the loaded session unchanged.
	rand := s.cfg.rand
	s.cfg.rand = bytes.NewReader(nil)
	err = s.prepareResponseNonces(&cmdCtx{sessions: []authSession{{handle: hm2}}})
	s.cfg.rand = rand
	if err == nil || rcOf(err) != tpm2.TPMRCFailure {
		t.Fatalf("nonce failure: %v", err)
	}
	sessionSlotsTestCounts(t, s, 3, 4)
	if loaded = sessionSlotsTestHandles(t, tr, 0x02000000); !loaded[hm2] {
		t.Fatalf("nonce failure removed session: %v", loaded)
	}

	// A non-continuing response consumes exactly its own loaded session.
	s.responseAuth(&cmdCtx{sessions: []authSession{{handle: hm2}}}, nil)
	sessionSlotsTestCounts(t, s, 2, 3)
	loaded = sessionSlotsTestHandles(t, tr, 0x02000000)
	if loaded[hm2] || !loaded[policy] || !loaded[trial] || len(loaded) != 2 {
		t.Fatalf("loaded handles after consumption = %v", loaded)
	}

	firstSaved, err := (tpm2.ContextSave{SaveHandle: policy}).Execute(tr)
	if err != nil {
		t.Fatalf("ContextSave(policy): %v", err)
	}
	sessionSlotsTestCounts(t, s, 1, 3)

	// Resume drops loaded sessions but preserves the saved reservations.
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatalf("Shutdown(STATE): %v", err)
	}
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatalf("Startup(STATE): %v", err)
	}
	sessionSlotsTestCounts(t, s, 0, 2)
	if loaded = sessionSlotsTestHandles(t, tr, 0x02000000); len(loaded) != 0 {
		t.Fatalf("resume kept loaded handles: %v", loaded)
	}
	// Loading either reservation replaces its reservation with a loaded slot.
	if _, err := (tpm2.ContextLoad{Context: saved.Context}).Execute(tr); err != nil {
		t.Fatalf("ContextLoad(hm): %v", err)
	}
	sessionSlotsTestCounts(t, s, 1, 2)
	if _, err := (tpm2.ContextLoad{Context: firstSaved.Context}).Execute(tr); err != nil {
		t.Fatalf("ContextLoad(policy): %v", err)
	}
	sessionSlotsTestCounts(t, s, 2, 2)
	if loaded = sessionSlotsTestHandles(t, tr, 0x02000000); !loaded[hm] || !loaded[policy] || len(loaded) != 2 {
		t.Fatalf("loaded handles after context reload = %v", loaded)
	}
}

func TestSessionSlotsOwner(t *testing.T) {
	slots := newSessionSlots()
	if slots.count() != 0 || slots.lookup(0x03000000) != nil {
		t.Fatal("new session slots not empty")
	}
	if !slots.inRange(0x02000000) || !slots.inRange(0x0300003f) || slots.inRange(0x03000040) || slots.inRange(0x80000000) {
		t.Fatal("session handle range mismatch")
	}
	saved := savedSessions{0x03000000: {sequence: 1}}
	h0, ok := slots.allocate(tpm2.TPMSEHMAC, saved)
	if !ok || h0 != 0x02000001 {
		t.Fatalf("allocate around reservation = %#x, %v", uint32(h0), ok)
	}
	hm := &session{Handle: h0, Lifetime: 11, Type: tpm2.TPMSEHMAC}
	slots.install(h0, hm)
	policy, ok := slots.allocate(tpm2.TPMSEPolicy, saved)
	if !ok || policy != 0x03000002 {
		t.Fatalf("allocate policy = %#x, %v", uint32(policy), ok)
	}
	ps := &session{Handle: policy, Lifetime: 12, Type: tpm2.TPMSEPolicy}
	slots.install(policy, ps)
	if slots.count() != 2 || slots.lookup(h0) != hm || slots.lookup(policy) != ps {
		t.Fatal("installed membership mismatch")
	}
	if removed := slots.remove(h0); removed != hm || removed.Lifetime != 11 || slots.lookup(h0) != nil {
		t.Fatalf("remove did not return old installation: %+v", removed)
	}
	var visited []*session
	for sess := range slots.all() {
		visited = append(visited, sess)
	}
	if len(visited) != 1 || visited[0] != ps {
		t.Fatalf("all visited %+v", visited)
	}
	saved[h0] = savedSession{sequence: 2}
	if !saved.reserved(0x03000000) || !saved.reserved(h0) || saved.reserved(policy) {
		t.Fatal("saved reservation lookup mismatch")
	}
}
