package conformance_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/dlski/tpmsim/tpmsim/tpmsimtest"
	"github.com/google/go-tpm/tpm2"
)

type inspectCountingClock struct {
	mu    sync.Mutex
	now   time.Time
	calls int
}

func (c *inspectCountingClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return c.now
}

func (c *inspectCountingClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func (c *inspectCountingClock) Count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

type inspectCountingRand struct {
	mu    sync.Mutex
	r     io.Reader
	reads int
	bytes int
}

func (r *inspectCountingRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, err := r.r.Read(p)
	r.reads++
	r.bytes += n
	return n, err
}

func (r *inspectCountingRand) Counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads, r.bytes
}

func mustSnapshot(t *testing.T, s *tpmsim.TPM) inspect.Snapshot {
	t.Helper()
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	return snap
}

func findObject(t *testing.T, snap inspect.Snapshot, handle uint32) inspect.Object {
	t.Helper()
	for _, o := range snap.Startup.Objects {
		if o.Handle == handle {
			return o
		}
	}
	t.Fatalf("object handle 0x%x not in snapshot", handle)
	return inspect.Object{}
}

func findSession(t *testing.T, snap inspect.Snapshot, handle uint32) inspect.Session {
	t.Helper()
	for _, sess := range snap.Startup.Sessions {
		if sess.Handle == handle {
			return sess
		}
	}
	t.Fatalf("session handle 0x%x not in snapshot", handle)
	return inspect.Session{}
}

func findPCR(t *testing.T, snap inspect.Snapshot, bank uint16, index int) []byte {
	t.Helper()
	for _, p := range snap.Startup.PCRs {
		if p.Bank == bank && p.Index == index {
			return p.Value
		}
	}
	t.Fatalf("PCR bank 0x%x index %d not in snapshot", bank, index)
	return nil
}

func findNV(t *testing.T, snap inspect.Snapshot, index uint32) inspect.NV {
	t.Helper()
	for _, n := range snap.Persistent.NV {
		if n.Index == index {
			return n
		}
	}
	t.Fatalf("NV index 0x%x not in snapshot", index)
	return inspect.NV{}
}

func TestInspectDisabled(t *testing.T) {
	s := tpmsimtest.New(t, tpmsim.WithSeed([]byte("inspect-disabled")))
	if _, err := s.Snapshot(); !errors.Is(err, inspect.ErrDisabled) || !errors.Is(err, tpmsim.ErrInspectDisabled) {
		t.Fatalf("Snapshot on default TPM: %v, want inspect.ErrDisabled", err)
	}

	direct, err := tpmsim.Open(tpmsim.WithSeed([]byte("inspect-disabled-open")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := direct.Snapshot(); !errors.Is(err, inspect.ErrDisabled) {
		t.Fatalf("Open without Inspect: %v, want inspect.ErrDisabled", err)
	}
	if err := direct.Close(); err != nil {
		t.Fatal(err)
	}

	b := tpmsim.NewBuilder().With(tpmsim.WithSeed([]byte("inspect-builder-off")))
	off, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := off.Snapshot(); !errors.Is(err, inspect.ErrDisabled) {
		t.Fatalf("Builder without Inspect: %v, want inspect.ErrDisabled", err)
	}
	if err := off.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := off.Snapshot(); !errors.Is(err, inspect.ErrDisabled) {
		t.Fatalf("closed Builder without Inspect: %v, want inspect.ErrDisabled", err)
	}

	on, err := b.Inspect().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer on.Close()
	if snap := mustSnapshot(t, on); !snap.Observation.Enabled {
		t.Fatal("Builder.Inspect did not enable observation")
	}
}

func TestInspectOverviewAndManufacturedEKs(t *testing.T) {
	fixed := time.Unix(1700000000, 0).UTC()
	b := tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithNVBufferMax(768)).
		Inspect().
		With(
			tpmsim.WithSeed([]byte("inspect-overview")),
			tpmsim.WithClock(func() time.Time { return fixed }),
			tpmsim.WithMaxObjects(5),
			tpmsim.WithMaxSessions(6),
			tpmsim.WithVendor(tpmsim.Vendor{
				Manufacturer:    "TEST",
				Model:           "inspect",
				FirmwareVersion: 0x0002000000000003,
				SpecRevision:    185,
			}),
		)
	s, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	snap := mustSnapshot(t, s)

	if snap.Instance.Closed {
		t.Fatal("new TPM reports Closed")
	}
	if snap.Instance.Profile.NVBufferMax != 768 || snap.Instance.Limits.NVBufferMax != 768 {
		t.Fatalf("profile/limit NVBufferMax = %d/%d, want 768", snap.Instance.Profile.NVBufferMax, snap.Instance.Limits.NVBufferMax)
	}
	lim := snap.Instance.Limits
	if lim.NVIndexMax != 2048 || lim.MaxObjects != 5 || lim.MaxSessions != 6 || lim.MaxCommandSize != 4096 || lim.PCRCount != 24 {
		t.Fatalf("unexpected limits %+v", lim)
	}
	if len(lim.PCRBanks) != 4 {
		t.Fatalf("PCR banks = %v, want four", lim.PCRBanks)
	}
	foundSHA256 := false
	for _, a := range snap.Instance.Algorithms {
		if a.Alg == uint16(tpm2.TPMAlgSHA256) && a.Attributes != 0 {
			foundSHA256 = true
		}
	}
	if !foundSHA256 {
		t.Fatal("SHA-256 is missing from the enabled algorithms")
	}

	v := snap.Persistent.Vendor
	if v.Manufacturer != "TEST" || v.Model != "inspect" || v.FirmwareVersion != 0x0002000000000003 || v.SpecRevision != 185 {
		t.Fatalf("vendor = %+v", v)
	}
	if snap.Persistent.ClockMS != 0 || snap.Persistent.ResetCount != 0 || snap.Persistent.RestartCount != 0 || !snap.Persistent.Safe {
		t.Fatalf("unexpected lifecycle state %+v", snap.Persistent)
	}
	if snap.Persistent.Lockout.InLockout || snap.Persistent.Lockout.FailureCount != 0 {
		t.Fatalf("unexpected lockout state %+v", snap.Persistent.Lockout)
	}

	if len(snap.Persistent.EKs) != 2 {
		t.Fatalf("EKs = %d, want 2", len(snap.Persistent.EKs))
	}
	for _, ek := range snap.Persistent.EKs {
		var tmpl tpm2.TPMTPublic
		switch ek.Alg {
		case inspect.EKRSA2048:
			tmpl = tpm2.RSAEKTemplate
		case inspect.EKECCP256:
			tmpl = tpm2.ECCEKTemplate
		default:
			t.Fatalf("unexpected EK alg %d", ek.Alg)
		}
		pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](ek.Public.Raw)
		if err != nil {
			t.Fatalf("EK public raw: %v", err)
		}
		if !bytes.Equal(tpm2.Marshal(*pub), ek.Public.Raw) {
			t.Fatal("EK public raw does not round-trip")
		}
		name, err := tpm2.ObjectName(pub)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(name.Buffer, ek.Name) {
			t.Fatal("EK Name does not match its public area")
		}
		if ek.Public.Type != uint16(pub.Type) || ek.Public.NameAlg != uint16(pub.NameAlg) {
			t.Fatalf("EK public summary %+v does not match parsed %+v", ek.Public, pub)
		}
		if !bytes.Equal(ek.Public.AuthPolicy, tmpl.AuthPolicy.Buffer) {
			t.Fatal("EK authPolicy does not match its credential profile template")
		}
		if ek.NVIndex != ekNVIndexForTest(ek.Alg) {
			t.Fatalf("EK %d NVIndex = 0x%x, want 0x%x", ek.Alg, ek.NVIndex, ekNVIndexForTest(ek.Alg))
		}
		nv := findNV(t, snap, ek.NVIndex)
		if !nv.Written || int(nv.Size) != len(s.EKCertificate(tpmsim.EKAlg(ek.Alg))) {
			t.Fatalf("EK NV metadata %+v does not match certificate length", nv)
		}
	}
	if snap.Persistent.NV[0].Index >= snap.Persistent.NV[1].Index {
		t.Fatal("snapshot NV entries are not sorted by index")
	}

	if !snap.Observation.Enabled || snap.Observation.LastLifetime != 0 {
		t.Fatalf("unexpected observation state %+v", snap.Observation)
	}
	if snap.Observation.Cursor != 0 || snap.Observation.Trace.Enabled {
		t.Fatalf("unexpected trace placeholders %+v", snap.Observation)
	}
}

// ekNVIndexForTest mirrors the standard EK certificate NV indices without
// exposing internal helpers in the public package.
func ekNVIndexForTest(a inspect.EKAlg) uint32 {
	switch a {
	case inspect.EKRSA2048:
		return 0x01C00002
	case inspect.EKECCP256:
		return 0x01C0000A
	}
	return 0
}

func TestInspectStateTransitions(t *testing.T) {
	s, err := tpmsim.NewBuilder().
		Inspect().
		With(tpmsim.WithSeed([]byte("inspect-transitions")), tpmsim.WithMaxSessions(4)).
		Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()

	initial := mustSnapshot(t, s)
	if len(initial.Startup.Objects) != 0 || len(initial.Startup.Sessions) != 0 {
		t.Fatalf("fresh startup has %d objects and %d sessions", len(initial.Startup.Objects), len(initial.Startup.Sessions))
	}
	if len(initial.Startup.PCRs) != 4*24 || initial.Startup.PCRUpdateCounter != 21 {
		t.Fatalf("PCR projection has %d rows and counter %d", len(initial.Startup.PCRs), initial.Startup.PCRUpdateCounter)
	}
	if !bytes.Equal(findPCR(t, initial, uint16(tpm2.TPMAlgSHA256), 0), make([]byte, 32)) {
		t.Fatal("PCR 0 did not start at zero")
	}
	if !bytes.Equal(findPCR(t, initial, uint16(tpm2.TPMAlgSHA256), 17), bytes.Repeat([]byte{0xff}, 32)) {
		t.Fatal("PCR 17 did not start at all ones")
	}

	srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	srkNamed := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}
	afterSRK := mustSnapshot(t, s)
	if len(afterSRK.Startup.Objects) != 1 {
		t.Fatalf("objects after CreatePrimary = %d, want 1", len(afterSRK.Startup.Objects))
	}
	srkObj := findObject(t, afterSRK, uint32(srk.ObjectHandle))
	if srkObj.Lifetime == 0 || srkObj.Handle != uint32(srk.ObjectHandle) || srkObj.Hierarchy != uint32(tpm2.TPMRHOwner) {
		t.Fatalf("unexpected SRK object %+v", srkObj)
	}
	if !bytes.Equal(srkObj.Name, srk.Name.Buffer) {
		t.Fatal("snapshot object Name does not match the TPM response")
	}
	if srkObj.Public.Type != uint16(tpm2.TPMAlgRSA) || srkObj.Public.NameAlg != uint16(tpm2.TPMAlgSHA256) || len(srkObj.Public.Raw) == 0 {
		t.Fatalf("unexpected SRK public projection %+v", srkObj.Public)
	}
	if afterSRK.Observation.LastLifetime != srkObj.Lifetime {
		t.Fatalf("LastLifetime = %d, want %d", afterSRK.Observation.LastLifetime, srkObj.Lifetime)
	}

	requiredPolicy := bytes.Repeat([]byte{0x5a}, 32)
	childTmpl := signTemplate(tpm2.TPMAlgECC)
	childTmpl.AuthPolicy = tpm2.TPM2BDigest{Buffer: requiredPolicy}
	cr, err := (tpm2.Create{
		ParentHandle: srkNamed,
		InPublic:     tpm2.New2B(childTmpl),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	afterCreate := mustSnapshot(t, s)
	if len(afterCreate.Startup.Objects) != 1 {
		t.Fatalf("TPM2_Create installed %d loaded objects, want 1", len(afterCreate.Startup.Objects))
	}
	lr, err := (tpm2.Load{
		ParentHandle: srkNamed,
		InPrivate:    cr.OutPrivate,
		InPublic:     cr.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	afterLoad := mustSnapshot(t, s)
	if len(afterLoad.Startup.Objects) != 2 {
		t.Fatalf("objects after Load = %d, want 2", len(afterLoad.Startup.Objects))
	}
	childObj := findObject(t, afterLoad, uint32(lr.ObjectHandle))
	if childObj.Lifetime == 0 || childObj.Lifetime == srkObj.Lifetime {
		t.Fatalf("child lifetime %d, parent lifetime %d", childObj.Lifetime, srkObj.Lifetime)
	}
	if childObj.Parent != uint32(srk.ObjectHandle) || childObj.ParentLifetime != srkObj.Lifetime {
		t.Fatalf("child parent %+v, want handle 0x%x lifetime %d", childObj, srk.ObjectHandle, srkObj.Lifetime)
	}
	if !bytes.Equal(childObj.Name, lr.Name.Buffer) || !bytes.Equal(childObj.Public.AuthPolicy, requiredPolicy) {
		t.Fatalf("child projection has name %x and policy %x", childObj.Name, childObj.Public.AuthPolicy)
	}

	policySess := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	trialSess := startPolicySession(t, tr, tpm2.TPMSETrial)
	afterSessions := mustSnapshot(t, s)
	if len(afterSessions.Startup.Sessions) != 2 {
		t.Fatalf("sessions = %d, want 2", len(afterSessions.Startup.Sessions))
	}
	pSess := findSession(t, afterSessions, uint32(policySess))
	tSess := findSession(t, afterSessions, uint32(trialSess))
	if pSess.Type != inspect.SessionPolicy || tSess.Type != inspect.SessionTrial {
		t.Fatalf("session types policy=%d trial=%d", pSess.Type, tSess.Type)
	}
	if pSess.Hash != uint16(tpm2.TPMAlgSHA256) || tSess.Hash != uint16(tpm2.TPMAlgSHA256) {
		t.Fatal("session hash is not SHA-256")
	}
	if pSess.Lifetime == 0 || tSess.Lifetime == 0 || pSess.Lifetime == tSess.Lifetime {
		t.Fatalf("session lifetimes policy=%d trial=%d", pSess.Lifetime, tSess.Lifetime)
	}
	if !bytes.Equal(pSess.PolicyDigest, make([]byte, 32)) {
		t.Fatal("new policy session does not start with a zero digest")
	}

	policySecretEndorsement(t, tr, policySess)
	policySecretEndorsement(t, tr, trialSess)
	wantPolicy := policyDigest(t, tr, policySess)
	wantTrial := policyDigest(t, tr, trialSess)
	afterPolicy := mustSnapshot(t, s)
	pSess = findSession(t, afterPolicy, uint32(policySess))
	tSess = findSession(t, afterPolicy, uint32(trialSess))
	if !bytes.Equal(pSess.PolicyDigest, wantPolicy) {
		t.Fatal("snapshot policy session digest does not match PolicyGetDigest")
	}
	if !bytes.Equal(tSess.PolicyDigest, wantTrial) {
		t.Fatal("snapshot trial session digest does not match PolicyGetDigest")
	}

	policyKey := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(wantPolicy, false))
	if err := policySign(tr, policyKey, newRawPolicySession(policySess, true, nil)); err != nil {
		t.Fatalf("policy-authorized use: %v", err)
	}
	afterUse := mustSnapshot(t, s)
	pSess = findSession(t, afterUse, uint32(policySess))
	if !bytes.Equal(pSess.PolicyDigest, make([]byte, 32)) {
		t.Fatalf("policy digest after use = %x, want zero", pSess.PolicyDigest)
	}
	keyObj := findObject(t, afterUse, uint32(policyKey.ObjectHandle))
	if !bytes.Equal(keyObj.Public.AuthPolicy, wantPolicy) {
		t.Fatal("required object policy digest changed after policy use")
	}

	if _, err := (tpm2.FlushContext{FlushHandle: lr.ObjectHandle}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(object): %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: policySess}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(policy): %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: trialSess}).Execute(tr); err != nil {
		t.Fatalf("FlushContext(trial): %v", err)
	}
	afterFlush := mustSnapshot(t, s)
	if len(afterFlush.Startup.Objects) != 2 || len(afterFlush.Startup.Sessions) != 0 {
		t.Fatalf("after flush: %d objects, %d sessions", len(afterFlush.Startup.Objects), len(afterFlush.Startup.Sessions))
	}
	if afterFlush.Observation.LastLifetime < afterUse.Observation.LastLifetime {
		t.Fatal("lifetime counter moved backwards")
	}
}

func TestInspectPCRsNVLockoutAndLifecycle(t *testing.T) {
	now := time.Unix(1700000100, 0).UTC()
	s, err := tpmsim.NewBuilder().
		Inspect().
		With(
			tpmsim.WithSeed([]byte("inspect-lifecycle")),
			tpmsim.WithClock(func() time.Time { return now }),
		).
		Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()

	extendDigest := bytes.Repeat([]byte{0xab}, 32)
	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.TPMHandle(0),
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
			{HashAlg: tpm2.TPMAlgSHA256, Digest: extendDigest},
		}},
	}).Execute(tr); err != nil {
		t.Fatalf("PCR_Extend: %v", err)
	}
	afterExtend := mustSnapshot(t, s)
	if afterExtend.Startup.PCRUpdateCounter != 22 {
		t.Fatalf("PCR update counter = %d, want 22", afterExtend.Startup.PCRUpdateCounter)
	}
	if bytes.Equal(findPCR(t, afterExtend, uint16(tpm2.TPMAlgSHA256), 0), make([]byte, 32)) {
		t.Fatal("PCR 0 did not change after extend")
	}

	idx := tpm2.TPMHandle(0x01500061)
	nvMarker := []byte("synthetic-nv-payload-marker-123456")
	nvPub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   uint16(len(nvMarker)),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(nvPub),
	}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	beforeWrite := mustSnapshot(t, s)
	nv := findNV(t, beforeWrite, uint32(idx))
	if nv.Written || int(nv.Size) != len(nvMarker) || !bytes.Equal(nv.Name, nrp.NVName.Buffer) {
		t.Fatalf("nearly fresh NV metadata %+v", nv)
	}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: idx, Name: nrp.NVName},
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: nvMarker},
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	afterWrite := mustSnapshot(t, s)
	nv = findNV(t, afterWrite, uint32(idx))
	if !nv.Written || nv.Attributes == 0 {
		t.Fatalf("NV after write = %+v", nv)
	}

	// A DA-protected key drives the lockout status projection.
	daKey := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(tpm2.RSAEKTemplate.AuthPolicy.Buffer, false))
	for i := 0; i < 3; i++ {
		if err := policySign(tr, daKey, tpm2.PasswordAuth([]byte("wrong-password"))); err == nil {
			t.Fatalf("wrong password %d succeeded", i+1)
		}
	}
	locked := mustSnapshot(t, s)
	if !locked.Persistent.Lockout.InLockout || locked.Persistent.Lockout.LockoutTimerMS == 0 {
		t.Fatalf("lockout status after three failures = %+v", locked.Persistent.Lockout)
	}

	now = now.Add(1500 * time.Millisecond)
	// Snapshot itself does not advance the simulated clock.
	stillOld := mustSnapshot(t, s)
	if stillOld.Persistent.ClockMS != 0 {
		t.Fatalf("snapshot advanced the clock to %d", stillOld.Persistent.ClockMS)
	}
	if err := getCapability(t, s); err != nil {
		t.Fatalf("GetCapability: %v", err)
	}
	clocked := mustSnapshot(t, s)
	if clocked.Persistent.ClockMS != 1500 {
		t.Fatalf("clock = %d after a command, want 1500", clocked.Persistent.ClockMS)
	}

	// Reset clears startup state and PCRs, keeps persistent NV and clock, and
	// advances only the reset counter.
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	afterReset := mustSnapshot(t, s)
	if afterReset.Persistent.ResetCount != 1 || afterReset.Persistent.RestartCount != 0 || !afterReset.Persistent.Safe {
		t.Fatalf("counters after Reset: %+v", afterReset.Persistent)
	}
	if len(afterReset.Startup.Objects) != 0 || len(afterReset.Startup.Sessions) != 0 {
		t.Fatal("Reset did not clear transient objects and sessions")
	}
	if afterReset.Startup.PCRUpdateCounter != 21 ||
		!bytes.Equal(findPCR(t, afterReset, uint16(tpm2.TPMAlgSHA256), 0), make([]byte, 32)) {
		t.Fatal("Reset did not restore PCRs")
	}
	if afterReset.Persistent.ClockMS != 1500 || !findNV(t, afterReset, uint32(idx)).Written {
		t.Fatal("Reset lost persistent clock or NV")
	}
	if afterReset.Observation.LastLifetime != clocked.Observation.LastLifetime {
		t.Fatal("Reset reset the observation lifetime counter")
	}

	// Restart advances only the restart counter.
	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	afterRestart := mustSnapshot(t, s)
	if afterRestart.Persistent.ResetCount != 1 || afterRestart.Persistent.RestartCount != 1 || !afterRestart.Persistent.Safe {
		t.Fatalf("counters after Restart: %+v", afterRestart.Persistent)
	}
	if len(afterRestart.Startup.Objects) != 0 || len(afterRestart.Startup.Sessions) != 0 {
		t.Fatal("Restart did not clear transient state")
	}
	if !findNV(t, afterRestart, uint32(idx)).Written {
		t.Fatal("Restart lost persistent NV")
	}
}

func TestInspectHandleReuseAndBuilderReuse(t *testing.T) {
	b := tpmsim.NewBuilder().
		Inspect().
		With(
			tpmsim.WithSeed([]byte("inspect-lifetimes")),
			tpmsim.WithMaxObjects(1),
			tpmsim.WithMaxSessions(1),
		)
	s, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()

	tmpl := signTemplate(tpm2.TPMAlgECC)
	first := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
	firstObj := findObject(t, mustSnapshot(t, s), uint32(first.ObjectHandle))
	if firstObj.Lifetime == 0 {
		t.Fatal("observed allocation has lifetime 0")
	}
	if _, err := (tpm2.FlushContext{FlushHandle: first.ObjectHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	empty := mustSnapshot(t, s)
	if len(empty.Startup.Objects) != 0 {
		t.Fatal("flushed object remains in snapshot")
	}
	second := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
	secondObj := findObject(t, mustSnapshot(t, s), uint32(second.ObjectHandle))
	if secondObj.Handle != firstObj.Handle {
		t.Fatalf("slot was not reused: first 0x%x second 0x%x", firstObj.Handle, secondObj.Handle)
	}
	if secondObj.Lifetime <= firstObj.Lifetime {
		t.Fatalf("reused object handle aliased lifetime %d (new %d)", firstObj.Lifetime, secondObj.Lifetime)
	}

	ps1 := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	sess1 := findSession(t, mustSnapshot(t, s), uint32(ps1))
	if _, err := (tpm2.FlushContext{FlushHandle: ps1}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	ps2 := startPolicySession(t, tr, tpm2.TPMSETrial)
	sess2 := findSession(t, mustSnapshot(t, s), uint32(ps2))
	if sess2.Handle != sess1.Handle {
		t.Fatalf("session slot was not reused: first 0x%x second 0x%x", sess1.Handle, sess2.Handle)
	}
	if sess2.Lifetime <= sess1.Lifetime {
		t.Fatalf("reused session handle aliased lifetime %d (new %d)", sess1.Lifetime, sess2.Lifetime)
	}
	if sess2.Type != inspect.SessionTrial {
		t.Fatalf("reused session type = %d, want trial", sess2.Type)
	}

	// Reset clears allocations but never rewinds the lifetime counter.
	beforeReset := mustSnapshot(t, s)
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	afterReset := mustSnapshot(t, s)
	if len(afterReset.Startup.Objects) != 0 || len(afterReset.Startup.Sessions) != 0 {
		t.Fatal("Reset left allocations behind")
	}
	if afterReset.Observation.LastLifetime != beforeReset.Observation.LastLifetime {
		t.Fatal("Reset rewound the observation lifetime counter")
	}
	third := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
	thirdObj := findObject(t, mustSnapshot(t, s), uint32(third.ObjectHandle))
	if thirdObj.Lifetime <= sess2.Lifetime {
		t.Fatalf("post-reset lifetime %d did not exceed previous %d", thirdObj.Lifetime, sess2.Lifetime)
	}

	// A second Open from the same builder has an independent observation
	// stream and independent lifetime counter.
	s2, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	other := createPrimary(t, s2.Transport(), tpm2.TPMRHOwner, tmpl)
	otherObj := findObject(t, mustSnapshot(t, s2), uint32(other.ObjectHandle))
	if otherObj.Lifetime != 1 {
		t.Fatalf("new instance first lifetime = %d, want 1", otherObj.Lifetime)
	}
}

func TestInspectClockRandAndClosure(t *testing.T) {
	clock := &inspectCountingClock{now: time.Unix(1700000200, 0).UTC()}
	rng := &inspectCountingRand{r: newFixedRand()}
	s, err := tpmsim.NewBuilder().
		Inspect().
		With(
			tpmsim.WithSeed([]byte("inspect-clock-rand")),
			tpmsim.WithClock(clock.Now),
			tpmsim.WithRand(rng),
		).
		Open()
	if err != nil {
		t.Fatal(err)
	}

	clockBefore := clock.Count()
	readsBefore, bytesBefore := rng.Counts()
	for i := 0; i < 3; i++ {
		snap := mustSnapshot(t, s)
		if snap.Instance.Closed {
			t.Fatal("live snapshot reports Closed")
		}
	}
	if clock.Count() != clockBefore {
		t.Fatalf("Snapshot called the clock %d time(s)", clock.Count()-clockBefore)
	}
	if reads, n := rng.Counts(); reads != readsBefore || n != bytesBefore {
		t.Fatalf("Snapshot consumed randomness: reads %d->%d bytes %d->%d", readsBefore, reads, bytesBefore, n)
	}

	clock.Set(clock.now.Add(2 * time.Second))
	if err := getCapability(t, s); err != nil {
		t.Fatal(err)
	}
	live := mustSnapshot(t, s)
	if live.Persistent.ClockMS != 2000 {
		t.Fatalf("clock = %d, want 2000", live.Persistent.ClockMS)
	}
	lastObjects := len(live.Startup.Objects)

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	clockAfterClose := clock.Count()
	readsAfterClose, bytesAfterClose := rng.Counts()
	closed := mustSnapshot(t, s)
	if !closed.Instance.Closed {
		t.Fatal("Snapshot after Close does not report Closed")
	}
	if closed.Persistent.ClockMS != live.Persistent.ClockMS || len(closed.Startup.Objects) != lastObjects {
		t.Fatal("closed snapshot lost the last state")
	}
	if clock.Count() != clockAfterClose {
		t.Fatalf("closed Snapshot called the clock %d time(s)", clock.Count()-clockAfterClose)
	}
	if reads, n := rng.Counts(); reads != readsAfterClose || n != bytesAfterClose {
		t.Fatal("closed Snapshot consumed randomness")
	}
}

func TestInspectMutationIsolation(t *testing.T) {
	s, err := tpmsim.NewBuilder().
		Inspect().
		With(tpmsim.WithSeed([]byte("inspect-detach"))).
		Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()

	createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	startPolicySession(t, tr, tpm2.TPMSEPolicy)
	idx := tpm2.TPMHandle(0x01500062)
	nvData := []byte("detach-nv-data")
	nvPub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   uint16(len(nvData)),
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(nvPub)}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(0), Digests: tpm2.TPMLDigestValues{
		Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{0x11}, 32)}},
	}}).Execute(tr); err != nil {
		t.Fatal(err)
	}

	baseline := mustSnapshot(t, s)
	baselineCopy := deepCopySnapshot(baseline)

	first := mustSnapshot(t, s)
	mutateSnapshot(&first)
	if !reflect.DeepEqual(baseline, baselineCopy) {
		t.Fatal("mutating one snapshot changed another snapshot")
	}
	second := mustSnapshot(t, s)
	if !reflect.DeepEqual(second, baselineCopy) {
		t.Fatal("mutating a snapshot changed the TPM state")
	}

	mutateSnapshot(&second)
	third := mustSnapshot(t, s)
	if !reflect.DeepEqual(third, baselineCopy) {
		t.Fatal("mutating a snapshot changed the TPM state or a later snapshot")
	}
}

func mutateSnapshot(s *inspect.Snapshot) {
	s.Instance.Closed = !s.Instance.Closed
	s.Instance.Profile.NVBufferMax = -1
	if len(s.Instance.Algorithms) > 0 {
		s.Instance.Algorithms[0].Alg ^= 0xffff
		s.Instance.Algorithms[0].Attributes ^= 0xffffffff
	}
	if len(s.Instance.Limits.PCRBanks) > 0 {
		s.Instance.Limits.PCRBanks[0] ^= 0xffff
	}
	s.Instance.Limits.NVBufferMax = -2
	for i := range s.Persistent.EKs {
		ek := &s.Persistent.EKs[i]
		ek.Alg ^= 0xff
		ek.NVIndex ^= 0xffffffff
		if len(ek.Name) > 0 {
			ek.Name[0] ^= 0xff
		}
		flipBytes(ek.Public.Raw)
		flipBytes(ek.Public.AuthPolicy)
	}
	for i := range s.Persistent.NV {
		n := &s.Persistent.NV[i]
		n.Index ^= 0xffffffff
		if len(n.Name) > 0 {
			n.Name[0] ^= 0xff
		}
		flipBytes(n.AuthPolicy)
		flipBytes(n.Raw)
	}
	for i := range s.Startup.Objects {
		o := &s.Startup.Objects[i]
		o.Lifetime ^= 0xffffffffffffffff
		if len(o.Name) > 0 {
			o.Name[0] ^= 0xff
		}
		flipBytes(o.Public.Raw)
		flipBytes(o.Public.AuthPolicy)
	}
	for i := range s.Startup.Sessions {
		sess := &s.Startup.Sessions[i]
		sess.Lifetime ^= 0xffffffffffffffff
		flipBytes(sess.PolicyDigest)
	}
	for i := range s.Startup.PCRs {
		flipBytes(s.Startup.PCRs[i].Value)
	}
}

func flipBytes(b []byte) {
	if len(b) > 0 {
		b[0] ^= 0xff
	}
}

func deepCopySnapshot(s inspect.Snapshot) inspect.Snapshot {
	return cloneInspectValue(reflect.ValueOf(s)).Interface().(inspect.Snapshot)
}

func cloneInspectValue(v reflect.Value) reflect.Value {
	switch v.Kind() {
	case reflect.Struct:
		out := reflect.New(v.Type()).Elem()
		for i := 0; i < v.NumField(); i++ {
			out.Field(i).Set(cloneInspectValue(v.Field(i)))
		}
		return out
	case reflect.Slice:
		if v.IsNil() {
			return reflect.Zero(v.Type())
		}
		out := reflect.MakeSlice(v.Type(), v.Len(), v.Len())
		for i := 0; i < v.Len(); i++ {
			out.Index(i).Set(cloneInspectValue(v.Index(i)))
		}
		return out
	default:
		return v
	}
}

func TestInspectSecretFree(t *testing.T) {
	seedMarker := []byte("SEED-SECRET-MARKER-0123456789")
	s, err := tpmsim.NewBuilder().
		Inspect().
		With(tpmsim.WithSeed(seedMarker), tpmsim.WithRand(newFixedRand())).
		Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()

	idx := tpm2.TPMHandle(0x01500063)
	nvData := []byte("SECRET-NV-CONTENTS-MARKER-987654321")
	nvPub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
		DataSize:   uint16(len(nvData)),
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(nvPub)}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: idx, Name: nrp.NVName},
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: nvData},
	}).Execute(tr); err != nil {
		t.Fatal(err)
	}

	srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	srkNamed := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}
	objectAuth := []byte("OBJECT-AUTH-SECRET-MARKER-2468")
	cr, err := (tpm2.Create{
		ParentHandle: srkNamed,
		InPublic:     tpm2.New2B(signTemplate(tpm2.TPMAlgECC)),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: objectAuth},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.Load{ParentHandle: srkNamed, InPrivate: cr.OutPrivate, InPublic: cr.OutPublic}).Execute(tr); err != nil {
		t.Fatal(err)
	}

	nonceCaller := []byte("NONCE-CALLER-SECRET-MARKER")
	sess, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: nonceCaller},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	nonceTPM := append([]byte(nil), sess.NonceTPM.Buffer...)
	if len(nonceTPM) == 0 {
		t.Fatal("StartAuthSession returned no nonceTPM")
	}

	snap := mustSnapshot(t, s)
	forbidden := [][]byte{
		seedMarker,
		nvData,
		objectAuth,
		nonceCaller,
		nonceTPM,
		s.EKCertificate(tpmsim.EKRSA2048),
	}
	for _, marker := range forbidden {
		if len(marker) < 8 {
			continue
		}
		for _, got := range snapshotBytes(snap) {
			if bytes.Contains(got, marker) {
				t.Fatalf("snapshot contains forbidden bytes %q", marker)
			}
		}
	}
}

func snapshotBytes(s inspect.Snapshot) [][]byte {
	var out [][]byte
	var walk func(reflect.Value)
	walk = func(v reflect.Value) {
		if !v.IsValid() {
			return
		}
		switch v.Kind() {
		case reflect.Struct:
			for i := 0; i < v.NumField(); i++ {
				walk(v.Field(i))
			}
		case reflect.Slice:
			if v.Type().Elem().Kind() == reflect.Uint8 {
				if v.Len() > 0 {
					out = append(out, v.Bytes())
				}
				return
			}
			for i := 0; i < v.Len(); i++ {
				walk(v.Index(i))
			}
		case reflect.String:
			out = append(out, []byte(v.String()))
		}
	}
	walk(reflect.ValueOf(s))
	return out
}

func TestInspectConcurrentReads(t *testing.T) {
	s, err := tpmsim.NewBuilder().
		Inspect().
		With(tpmsim.WithSeed([]byte("inspect-concurrent")), tpmsim.WithMaxSessions(4)).
		Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tr := s.Transport()

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				snap, err := s.Snapshot()
				if err != nil {
					errCh <- err
					return
				}
				if !snap.Observation.Enabled {
					errCh <- errors.New("snapshot reports observation disabled")
					return
				}
				for k := 1; k < len(snap.Persistent.NV); k++ {
					if snap.Persistent.NV[k-1].Index >= snap.Persistent.NV[k].Index {
						errCh <- errors.New("NV snapshot is not sorted")
						return
					}
				}
				for k := 1; k < len(snap.Startup.Objects); k++ {
					if snap.Startup.Objects[k-1].Handle > snap.Startup.Objects[k].Handle {
						errCh <- errors.New("object snapshot is not sorted")
						return
					}
				}
				for k := 1; k < len(snap.Startup.Sessions); k++ {
					if snap.Startup.Sessions[k-1].Handle > snap.Startup.Sessions[k].Handle {
						errCh <- errors.New("session snapshot is not sorted")
						return
					}
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			if _, err := (tpm2.GetCapability{
				Capability: tpm2.TPMCapTPMProperties, Property: 0x12c, PropertyCount: 1,
			}).Execute(tr); err != nil {
				errCh <- fmt.Errorf("GetCapability: %w", err)
				return
			}
			if _, err := (tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{
				PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0xff, 0xff, 0xff}}},
			}}).Execute(tr); err != nil {
				errCh <- fmt.Errorf("PCR_Read: %w", err)
				return
			}
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}
