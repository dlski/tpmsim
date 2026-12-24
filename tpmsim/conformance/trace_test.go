package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

type traceClock struct {
	mu    sync.Mutex
	now   time.Time
	calls int
}

func (c *traceClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return c.now
}

func (c *traceClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *traceClock) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

type traceRand struct {
	mu    sync.Mutex
	r     io.Reader
	reads int
	bytes int
	fail  bool
}

func (r *traceRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail {
		return 0, errors.New("synthetic randomness failure")
	}
	n, err := r.r.Read(p)
	r.reads++
	r.bytes += n
	return n, err
}

func (r *traceRand) setFail(v bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail = v
}

func (r *traceRand) counts() (int, int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reads, r.bytes
}

func traceFrame(tag uint16, cc tpm2.TPMCC, params ...byte) []byte {
	size := 10 + len(params)
	out := make([]byte, size)
	binary.BigEndian.PutUint16(out[0:2], tag)
	binary.BigEndian.PutUint32(out[2:6], uint32(size))
	binary.BigEndian.PutUint32(out[6:10], uint32(cc))
	copy(out[10:], params)
	return out
}

func traceMustOpen(t *testing.T, b *tpmsim.Builder) *tpmsim.TPM {
	t.Helper()
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Builder.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func tracePage(t *testing.T, s *tpmsim.TPM) inspect.Page {
	t.Helper()
	page, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter: %v", err)
	}
	return page
}

func traceRWExchange(t *testing.T, rw io.ReadWriteCloser, cmd []byte) []byte {
	t.Helper()
	if _, err := rw.Write(cmd); err != nil {
		t.Fatalf("RW.Write: %v", err)
	}
	var out []byte
	buf := make([]byte, 3)
	for {
		n, err := rw.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
		}
		if errors.Is(err, tpmsim.ErrNoResponse) {
			return out
		}
		if err != nil {
			t.Fatalf("RW.Read: %v", err)
		}
	}
}

func traceLastRecord(t *testing.T, page inspect.Page, cc tpm2.TPMCC) inspect.Record {
	t.Helper()
	for i := len(page.Records) - 1; i >= 0; i-- {
		r := page.Records[i]
		if r.Kind == inspect.RecordCommand && r.Command == uint32(cc) {
			return r
		}
	}
	t.Fatalf("no trace record for command 0x%x", uint32(cc))
	return inspect.Record{}
}

func traceEffect(t *testing.T, rec inspect.Record, kind string) inspect.Effect {
	t.Helper()
	for _, e := range rec.Effects {
		if e.Kind == kind {
			return e
		}
	}
	t.Fatalf("record %s has no %q effect: %+v", rec.CommandName, kind, rec.Effects)
	return inspect.Effect{}
}

func traceHasSessionRef(rec inspect.Record, handle uint32, lifetime uint64) bool {
	for _, ref := range rec.Sessions {
		if ref.Handle == handle && ref.Lifetime == lifetime {
			return true
		}
	}
	return false
}

func TestTraceTransportsMalformedAndRefused(t *testing.T) {
	off := traceMustOpen(t, tpmsim.NewBuilder().With(tpmsim.WithSeed([]byte("trace-off"))))
	if _, err := off.TraceAfter(0, 10); !errors.Is(err, inspect.ErrDisabled) {
		t.Fatalf("TraceAfter without Trace: %v, want inspect.ErrDisabled", err)
	}
	inspected := traceMustOpen(t, tpmsim.NewBuilder().Inspect().With(tpmsim.WithSeed([]byte("trace-inspect-only"))))
	if _, err := inspected.Snapshot(); err != nil {
		t.Fatalf("Inspect-only Snapshot: %v", err)
	}
	if _, err := inspected.TraceAfter(0, 10); !errors.Is(err, inspect.ErrDisabled) {
		t.Fatalf("TraceAfter with Inspect only: %v, want inspect.ErrDisabled", err)
	}

	clock := &traceClock{now: time.Unix(1700000000, 0).UTC()}
	s := traceMustOpen(t, tpmsim.NewBuilder().
		Trace(32).
		With(
			tpmsim.WithSeed([]byte("trace-transports")),
			tpmsim.WithClock(clock.Now),
			tpmsim.WithRand(&traceRand{r: newFixedRand()}),
		))
	tr := s.Transport()
	rw := s.RW()

	// RW startup: split reads must not add records, and the Write itself adds one.
	startup := traceFrame(0x8001, tpm2.TPMCCStartup, 0, 0)
	if _, err := rw.Write(startup); err != nil {
		t.Fatalf("RW startup: %v", err)
	}
	afterWrite := tracePage(t, s)
	if len(afterWrite.Records) != 1 {
		t.Fatalf("records after one RW Write = %d, want 1", len(afterWrite.Records))
	}
	var got []byte
	buf := make([]byte, 2)
	for {
		n, err := rw.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
		}
		if errors.Is(err, tpmsim.ErrNoResponse) {
			break
		}
		if err != nil {
			t.Fatalf("RW.Read: %v", err)
		}
	}
	if len(got) != 10 || binary.BigEndian.Uint32(got[6:10]) != uint32(tpm2.TPMRCInitialize) {
		t.Fatalf("RW startup response = %x, want TPM_RC_INITIALIZE", got)
	}
	afterReads := tracePage(t, s)
	if afterReads.LatestCursor != afterWrite.LatestCursor || len(afterReads.Records) != 1 {
		t.Fatalf("split reads changed the trace: %+v -> %+v", afterWrite, afterReads)
	}

	badTag := traceFrame(0x8003, tpm2.TPMCCGetCapability)
	if _, err := tr.Send(badTag); err != nil {
		t.Fatalf("Send bad tag: %v", err)
	}
	shortResp := traceRWExchange(t, rw, []byte{0x80, 0x01, 0x00})
	if len(shortResp) != 10 || binary.BigEndian.Uint32(shortResp[6:10]) != uint32(tpm2.TPMRCCommandSize) {
		t.Fatalf("short response = %x", shortResp)
	}
	badSize := append(traceFrame(0x8001, tpm2.TPMCCGetCapability), 0)
	if _, err := tr.Send(badSize); err != nil {
		t.Fatalf("Send bad size: %v", err)
	}
	unknown := traceFrame(0x8001, tpm2.TPMCC(0x199))
	if _, err := tr.Send(unknown); err != nil {
		t.Fatalf("Send unknown: %v", err)
	}
	signMissing := traceFrame(0x8001, tpm2.TPMCCSign, 0x80, 0, 0, 0)
	if _, err := rw.Write(signMissing); err != nil {
		t.Fatalf("RW sign missing auth: %v", err)
	}
	// Drain the pending sign response.
	buf = make([]byte, 10)
	if _, err := rw.Read(buf); err != nil {
		t.Fatalf("sign response Read: %v", err)
	}
	if binary.BigEndian.Uint32(buf[6:10]) != uint32(tpm2.TPMRCAuthMissing) {
		t.Fatalf("sign missing auth rc = 0x%x", binary.BigEndian.Uint32(buf[6:10]))
	}
	shutdown := traceFrame(0x8001, tpm2.TPMCCShutdown, 0, 0)
	if _, err := tr.Send(shutdown); err != nil {
		t.Fatalf("Send shutdown: %v", err)
	}

	page := tracePage(t, s)
	if len(page.Records) != 7 {
		t.Fatalf("records = %d, want one per dispatch (7): %+v", len(page.Records), page.Records)
	}
	wantSeq := []uint64{1, 0, 0, 0, 2, 3, 4}
	for i, rec := range page.Records {
		if rec.Cursor != uint64(i+1) {
			t.Fatalf("record %d cursor = %d, want %d", i, rec.Cursor, i+1)
		}
		if rec.Seq != wantSeq[i] {
			t.Fatalf("record %d seq = %d, want %d", i, rec.Seq, wantSeq[i])
		}
		if rec.RequestLen <= 0 || rec.ResponseLen != 10 {
			t.Fatalf("record %d lengths = %d/%d, want positive/10", i, rec.RequestLen, rec.ResponseLen)
		}
	}
	if page.Records[0].CommandName != "TPM2_Startup" || page.Records[0].RC != uint32(tpm2.TPMRCInitialize) {
		t.Fatalf("startup record = %+v", page.Records[0])
	}
	if page.Records[1].CommandName != "TPM2_GetCapability" || page.Records[1].RC != 0x1e || page.Records[1].Seq != 0 {
		t.Fatalf("bad-tag record = %+v", page.Records[1])
	}
	if page.Records[2].CommandName != "malformed" || page.Records[2].Command != 0 || page.Records[2].RC != uint32(tpm2.TPMRCCommandSize) {
		t.Fatalf("short record = %+v", page.Records[2])
	}
	if page.Records[3].CommandName != "TPM2_GetCapability" || page.Records[3].RequestLen != 11 || page.Records[3].RC != uint32(tpm2.TPMRCCommandSize) {
		t.Fatalf("bad-size record = %+v", page.Records[3])
	}
	if page.Records[4].Command != 0x199 || page.Records[4].CommandName != "TPM_CC_0x00000199" || page.Records[4].RC != 0x143 {
		t.Fatalf("unknown record = %+v", page.Records[4])
	}
	if len(page.Records[5].Handles) != 1 || page.Records[5].Handles[0] != 0x80000000 ||
		page.Records[5].RC != uint32(tpm2.TPMRCAuthMissing) || len(page.Records[5].Effects) != 0 {
		t.Fatalf("refused sign record = %+v", page.Records[5])
	}
	if page.Records[6].CommandName != "TPM2_Shutdown" || page.Records[6].RC != 0 {
		t.Fatalf("shutdown record = %+v", page.Records[6])
	}
}

func TestTraceSequenceWrapAndBuilderReuse(t *testing.T) {
	for _, n := range []int{0, -1} {
		if s, err := tpmsim.NewBuilder().Trace(n).Open(); err == nil {
			_ = s.Close()
			t.Fatalf("Trace(%d) was accepted", n)
		}
	}
	b := tpmsim.NewBuilder().
		Trace(3).
		With(tpmsim.WithSeed([]byte("trace-wrap")), tpmsim.WithClock(func() time.Time { return time.Unix(1700000010, 0).UTC() }))
	s1 := traceMustOpen(t, b)
	tr := s1.Transport()
	cmd := traceFrame(0x8001, tpm2.TPMCCShutdown, 0, 0)
	for i := 0; i < 5; i++ {
		if _, err := tr.Send(cmd); err != nil {
			t.Fatalf("Shutdown %d: %v", i, err)
		}
	}
	page := tracePage(t, s1)
	if page.OldestCursor != 3 || page.LatestCursor != 5 || len(page.Records) != 3 || !page.Expired || page.Missed != 2 {
		t.Fatalf("ring after wrap = %+v", page)
	}
	for i, rec := range page.Records {
		if rec.Cursor != uint64(i+3) || rec.Seq != uint64(i+3) {
			t.Fatalf("wrapped record %d cursor/seq = %d/%d", i, rec.Cursor, rec.Seq)
		}
	}
	cases := []struct {
		cursor     uint64
		limit      int
		wantExp    bool
		wantMissed uint64
		wantCurs   []uint64
	}{
		{0, 10, true, 2, []uint64{3, 4, 5}},
		{1, 10, true, 1, []uint64{3, 4, 5}},
		{2, 10, false, 0, []uint64{3, 4, 5}},
		{3, 2, false, 0, []uint64{4, 5}},
		{4, 10, false, 0, []uint64{5}},
		{5, 10, false, 0, nil},
	}
	for _, tc := range cases {
		p, err := s1.TraceAfter(tc.cursor, tc.limit)
		if err != nil {
			t.Fatalf("TraceAfter(%d,%d): %v", tc.cursor, tc.limit, err)
		}
		if p.Expired != tc.wantExp || p.Missed != tc.wantMissed || p.OldestCursor != 3 || p.LatestCursor != 5 {
			t.Fatalf("TraceAfter(%d,%d) metadata = %+v", tc.cursor, tc.limit, p)
		}
		if len(p.Records) != len(tc.wantCurs) {
			t.Fatalf("TraceAfter(%d,%d) returned %d records, want %d", tc.cursor, tc.limit, len(p.Records), len(tc.wantCurs))
		}
		for i, want := range tc.wantCurs {
			if p.Records[i].Cursor != want {
				t.Fatalf("TraceAfter(%d,%d) record %d cursor = %d, want %d", tc.cursor, tc.limit, i, p.Records[i].Cursor, want)
			}
		}
	}
	snap, err := s1.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	obs := snap.Observation
	if !obs.Enabled || obs.Cursor != 5 ||
		!obs.Trace.Enabled || obs.Trace.Capacity != 3 || obs.Trace.Retained != 3 ||
		obs.Trace.OldestCursor != 3 || obs.Trace.LatestCursor != 5 {
		t.Fatalf("snapshot observation = %+v", obs)
	}

	s2 := traceMustOpen(t, b)
	fresh := tracePage(t, s2)
	if fresh.LatestCursor != 0 || fresh.OldestCursor != 0 || len(fresh.Records) != 0 || fresh.Expired {
		t.Fatalf("second builder Open shared trace stream: %+v", fresh)
	}
	if _, err := s2.Transport().Send(cmd); err != nil {
		t.Fatal(err)
	}
	if got := tracePage(t, s2); got.LatestCursor != 1 {
		t.Fatalf("second stream latest = %d, want 1", got.LatestCursor)
	}
	if got := tracePage(t, s1); got.LatestCursor != 5 {
		t.Fatalf("first stream changed to %d", got.LatestCursor)
	}
}

func TestTraceEffectsHandleReuseSessionsAndLifecycle(t *testing.T) {
	clock := &traceClock{now: time.Unix(1700000020, 0).UTC()}
	s := traceMustOpen(t, tpmsim.NewBuilder().
		Trace(256).
		With(
			tpmsim.WithSeed([]byte("trace-effects")),
			tpmsim.WithClock(clock.Now),
			tpmsim.WithMaxObjects(2),
			tpmsim.WithMaxSessions(2),
		))
	tr := s.Transport()
	tmpl := signTemplate(tpm2.TPMAlgECC)

	first := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
	firstAlloc := traceEffect(t, traceLastRecord(t, tracePage(t, s), tpm2.TPMCCCreatePrimary), inspect.EffectAllocated)
	if firstAlloc.Handle != uint32(first.ObjectHandle) || firstAlloc.Lifetime == 0 || !bytes.Equal(firstAlloc.Name, first.Name.Buffer) {
		t.Fatalf("first allocation effect = %+v", firstAlloc)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: first.ObjectHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	flushObj := traceEffect(t, traceLastRecord(t, tracePage(t, s), tpm2.TPMCCFlushContext), inspect.EffectFlushed)
	if flushObj.Handle != firstAlloc.Handle || flushObj.Lifetime != firstAlloc.Lifetime {
		t.Fatalf("flush effect = %+v, want handle/lifetime of %+v", flushObj, firstAlloc)
	}

	second := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	secondAlloc := traceEffect(t, traceLastRecord(t, tracePage(t, s), tpm2.TPMCCCreatePrimary), inspect.EffectAllocated)
	if secondAlloc.Handle != firstAlloc.Handle || secondAlloc.Lifetime <= firstAlloc.Lifetime {
		t.Fatalf("reused handle effect = %+v after %+v", secondAlloc, firstAlloc)
	}

	// Create returns a child public Name without loading an object; Load then
	// installs it with its own allocation effect.
	named := tpm2.NamedHandle{Handle: second.ObjectHandle, Name: second.Name}
	cr, err := (tpm2.Create{
		ParentHandle: named,
		InPublic:     tpm2.New2B(signTemplate(tpm2.TPMAlgECC)),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	createRec := traceLastRecord(t, tracePage(t, s), tpm2.TPMCCCreate)
	createdEff := traceEffect(t, createRec, inspect.EffectCreated)
	pub, err := cr.OutPublic.Contents()
	if err != nil {
		t.Fatal(err)
	}
	wantChildName, err := tpm2.ObjectName(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(createdEff.Name, wantChildName.Buffer) || createdEff.ParentLifetime != secondAlloc.Lifetime {
		t.Fatalf("created effect = %+v, want name %x parent %d", createdEff, wantChildName.Buffer, secondAlloc.Lifetime)
	}
	for _, e := range createRec.Effects {
		if e.Kind == inspect.EffectAllocated {
			t.Fatalf("Create reported a loaded allocation: %+v", createRec.Effects)
		}
	}
	lr, err := (tpm2.Load{ParentHandle: named, InPrivate: cr.OutPrivate, InPublic: cr.OutPublic}).Execute(tr)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	loadEff := traceEffect(t, traceLastRecord(t, tracePage(t, s), tpm2.TPMCCLoad), inspect.EffectAllocated)
	if loadEff.Handle != uint32(lr.ObjectHandle) || loadEff.Lifetime <= secondAlloc.Lifetime || !bytes.Equal(loadEff.Name, lr.Name.Buffer) {
		t.Fatalf("load allocation effect = %+v", loadEff)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: lr.ObjectHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: second.ObjectHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}

	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	sessAlloc := traceEffect(t, traceLastRecord(t, tracePage(t, s), tpm2.TPMCCStartAuthSession), inspect.EffectAllocated)
	if sessAlloc.Handle != uint32(ps) || sessAlloc.Lifetime == 0 {
		t.Fatalf("session allocation effect = %+v, handle %#x", sessAlloc, uint32(ps))
	}
	policySecretEndorsement(t, tr, ps)
	secretRec := traceLastRecord(t, tracePage(t, s), tpm2.TPMCCPolicySecret)
	digestEff := traceEffect(t, secretRec, inspect.EffectPolicyDigest)
	wantPolicy := policyDigest(t, tr, ps)
	if digestEff.Lifetime != sessAlloc.Lifetime || !bytes.Equal(digestEff.Digest, wantPolicy) {
		t.Fatalf("policy digest effect = %+v, want lifetime %d digest %x", digestEff, sessAlloc.Lifetime, wantPolicy)
	}
	if !traceHasSessionRef(secretRec, uint32(ps), sessAlloc.Lifetime) {
		t.Fatalf("PolicySecret session references = %+v, want policy session lifetime %d", secretRec.Sessions, sessAlloc.Lifetime)
	}

	key := createPrimary(t, tr, tpm2.TPMRHOwner, policySignTemplate(wantPolicy, false))
	if err := policySign(tr, key, newRawPolicySession(ps, true, nil)); err != nil {
		t.Fatalf("continuing policy Sign: %v", err)
	}
	contRec := traceLastRecord(t, tracePage(t, s), tpm2.TPMCCSign)
	contEff := traceEffect(t, contRec, inspect.EffectContinued)
	if contEff.Lifetime != sessAlloc.Lifetime || contEff.Handle != uint32(ps) || !traceHasSessionRef(contRec, uint32(ps), sessAlloc.Lifetime) {
		t.Fatalf("continued effect/refs = %+v / %+v", contEff, contRec.Sessions)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: ps}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	flushSess := traceEffect(t, traceLastRecord(t, tracePage(t, s), tpm2.TPMCCFlushContext), inspect.EffectFlushed)
	if flushSess.Lifetime != sessAlloc.Lifetime {
		t.Fatalf("flushed session effect = %+v", flushSess)
	}

	ps2 := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	if ps2 != ps {
		t.Fatalf("session handle was not reused: %#x vs %#x", uint32(ps2), uint32(ps))
	}
	sess2Alloc := traceEffect(t, traceLastRecord(t, tracePage(t, s), tpm2.TPMCCStartAuthSession), inspect.EffectAllocated)
	if sess2Alloc.Handle != sessAlloc.Handle || sess2Alloc.Lifetime <= sessAlloc.Lifetime {
		t.Fatalf("reused session allocation = %+v after %+v", sess2Alloc, sessAlloc)
	}
	policySecretEndorsement(t, tr, ps2)
	if err := policySign(tr, key, newRawPolicySession(ps2, false, nil)); err != nil {
		t.Fatalf("consuming policy Sign: %v", err)
	}
	consumeRec := traceLastRecord(t, tracePage(t, s), tpm2.TPMCCSign)
	consumeEff := traceEffect(t, consumeRec, inspect.EffectConsumed)
	if consumeEff.Lifetime != sess2Alloc.Lifetime || consumeEff.Handle != uint32(ps2) || !traceHasSessionRef(consumeRec, uint32(ps2), sess2Alloc.Lifetime) {
		t.Fatalf("consumed effect/refs = %+v / %+v", consumeEff, consumeRec.Sessions)
	}

	clock.advance(500 * time.Millisecond)
	if _, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTManufacturer),
		PropertyCount: 1,
	}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if got := traceLastRecord(t, tracePage(t, s), tpm2.TPMCCGetCapability).ClockMS; got != 500 {
		t.Fatalf("record clock = %d, want 500", got)
	}

	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if err := s.Restart(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	page, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter after Close: %v", err)
	}
	if !page.Closed {
		t.Fatal("closed trace page does not report Closed")
	}
	n := len(page.Records)
	if n < 3 {
		t.Fatalf("trace has %d records, want lifecycle tail", n)
	}
	wantLife := []string{inspect.LifecycleReset, inspect.LifecycleRestart, inspect.LifecycleClose}
	for i, want := range wantLife {
		rec := page.Records[n-3+i]
		if rec.Kind != inspect.RecordLifecycle || rec.Lifecycle != want || rec.CommandName != want || rec.Seq != 0 {
			t.Fatalf("lifecycle record %d = %+v, want %s", i, rec, want)
		}
	}
	closeCount := 0
	for _, rec := range page.Records {
		if rec.Kind == inspect.RecordLifecycle && rec.Lifecycle == inspect.LifecycleClose {
			closeCount++
		}
	}
	if closeCount != 1 {
		t.Fatalf("close lifecycle records = %d, want 1 (idempotent Close)", closeCount)
	}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Instance.Closed || snap.Observation.Cursor != page.LatestCursor {
		t.Fatalf("closed snapshot instance=%+v obs=%+v pageLatest=%d", snap.Instance.Closed, snap.Observation, page.LatestCursor)
	}
}

func TestTraceEffectSurvivesResponseAuthFailure(t *testing.T) { checkNonceFailure(t, false) }
func TestPlatformNonceFailureBeforeWrite(t *testing.T)        { checkNonceFailure(t, true) }
func checkNonceFailure(t *testing.T, platform bool) {
	profile := tpmsim.DefaultProfile()
	if platform {
		profile = profile.WithPlatformCommands()
	}
	rng := &traceRand{r: newFixedRand()}
	s := traceMustOpen(t, tpmsim.NewBuilder().Profile(profile).
		Trace(32).
		With(
			tpmsim.WithSeed([]byte("trace-auth-failure")),
			tpmsim.WithRand(rng),
			tpmsim.WithClock(func() time.Time { return time.Unix(1700000030, 0).UTC() }),
		))
	tr := s.Transport()
	policy := append([]byte(nil), tpm2.RSAEKTemplate.AuthPolicy.Buffer...)
	idx := tpm2.TPMHandle(0x015000C0)
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		DataSize:   4,
		Attributes: tpm2.TPMANV{AuthRead: true, AuthWrite: true, PolicyRead: true, PolicyWrite: true},
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace: %v", err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic: %v", err)
	}
	ps := validPolicySession(t, tr)
	rng.setFail(true)
	_, err = (tpm2.NVWrite{
		AuthHandle: tpm2.AuthHandle{Handle: idx, Name: nrp.NVName, Auth: newRawPolicySession(ps, true, nil)},
		NVIndex:    tpm2.NamedHandle{Handle: idx, Name: nrp.NVName},
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: []byte("data")},
	}).Execute(tr)
	rng.setFail(false)
	if policyRawRC(err) != 0x101 {
		t.Fatalf("NV_Write response-auth failure rc = 0x%x, want TPM_RC_FAILURE", policyRawRC(err))
	}
	page := tracePage(t, s)
	rec := traceLastRecord(t, page, tpm2.TPMCCNVWrite)
	if rec.RC != 0x101 {
		t.Fatalf("trace rc = 0x%x, want 0x101", rec.RC)
	}
	if platform {
		if len(rec.Effects) != 0 {
			t.Fatal("failed nonce preparation changed state")
		}
		pub, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
		if err != nil || !bytes.Equal(pub.NVName.Buffer, nrp.NVName.Buffer) {
			t.Fatal("WRITTEN set despite failed nonce preparation")
		}
		return
	}
	eff := traceEffect(t, rec, inspect.EffectNVWritten)
	if eff.NVIndex != uint32(idx) || eff.NVLength != 4 || eff.NVOffset != 0 {
		t.Fatalf("retained NV effect = %+v", eff)
	}
	secretRec := traceLastRecord(t, page, tpm2.TPMCCPolicySecret)
	if _, ok := traceEffectPresent(secretRec, inspect.EffectPolicyDigest); !ok {
		t.Fatalf("PolicySecret lost its digest effect: %+v", secretRec)
	}
	// Read through the normal authorization path. Observation describes the
	// write's range but deliberately omits the contents of the index.
	current, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: current.NVName}
	read, err := (tpm2.NVRead{AuthHandle: named, NVIndex: named, Size: 4}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read.Data.Buffer, []byte("data")) {
		t.Fatal("response failure unexpectedly rolled back the NV write")
	}

}

func traceEffectPresent(rec inspect.Record, kind string) (inspect.Effect, bool) {
	for _, e := range rec.Effects {
		if e.Kind == kind {
			return e, true
		}
	}
	return inspect.Effect{}, false
}

func TestTraceDetachedAndSanitized(t *testing.T) {
	seedMarker := []byte("TRACE-SEED-MARKER-0123456789")
	nvMarker := []byte("TRACE-NV-CONTENT-MARKER-987654321")
	authMarker := []byte("TRACE-AUTH-MARKER-2468")
	nonceMarker := []byte("TRACE-NONCE-CALLER-MARKER")
	rng := &traceRand{r: newFixedRand()}
	s := traceMustOpen(t, tpmsim.NewBuilder().
		Trace(64).
		With(
			tpmsim.WithSeed(seedMarker),
			tpmsim.WithRand(rng),
			tpmsim.WithClock(func() time.Time { return time.Unix(1700000040, 0).UTC() }),
		))
	tr := s.Transport()

	idx := tpm2.TPMHandle(0x015000C1)
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		DataSize:   uint16(len(nvMarker)),
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: idx, Name: nrp.NVName},
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: nvMarker},
	}).Execute(tr); err != nil {
		t.Fatal(err)
	}

	sr, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: nonceMarker},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	policySecretEndorsement(t, tr, sr.SessionHandle)

	srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	named := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}
	cr, err := (tpm2.Create{
		ParentHandle: named,
		InPublic:     tpm2.New2B(signTemplate(tpm2.TPMAlgECC)),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: authMarker},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.Load{ParentHandle: named, InPrivate: cr.OutPrivate, InPublic: cr.OutPublic}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	remove := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 1})
	_, _ = (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTManufacturer),
		PropertyCount: 1,
	}).Execute(tr)
	remove()

	baseline := tracePage(t, s)
	if len(baseline.Records) == 0 {
		t.Fatal("trace is empty")
	}
	for _, marker := range [][]byte{seedMarker, nvMarker, authMarker, nonceMarker, s.EKCertificate(tpmsim.EKRSA2048)} {
		if len(marker) < 8 {
			continue
		}
		for _, got := range traceValueBytes(reflect.ValueOf(baseline)) {
			if bytes.Contains(got, marker) {
				t.Fatalf("trace contains forbidden bytes %q", marker)
			}
		}
	}

	clone := cloneInspectValue(reflect.ValueOf(baseline)).Interface().(inspect.Page)
	mutateTracePage(&baseline)
	if !reflect.DeepEqual(tracePage(t, s), clone) {
		t.Fatal("mutating a returned trace page changed the TPM trace")
	}
	second := tracePage(t, s)
	mutateTracePage(&second)
	if !reflect.DeepEqual(tracePage(t, s), clone) {
		t.Fatal("mutating a later trace page changed the TPM trace or another page")
	}
}

func mutateTracePage(p *inspect.Page) {
	p.Closed = !p.Closed
	p.Expired = !p.Expired
	p.Missed ^= 0xffff
	for i := range p.Records {
		r := &p.Records[i]
		r.Cursor ^= 0xffff
		r.Seq ^= 0xffff
		r.RC ^= 0xffff
		if len(r.Handles) > 0 {
			r.Handles[0] ^= 0xff
		}
		for j := range r.Sessions {
			r.Sessions[j].Handle ^= 0xff
			r.Sessions[j].Lifetime ^= 0xffff
		}
		for j := range r.Faults {
			r.Faults[j] = "mutated"
		}
		for j := range r.Effects {
			e := &r.Effects[j]
			e.Kind = "mutated"
			e.Lifetime ^= 0xffff
			if len(e.Name) > 0 {
				e.Name[0] ^= 0xff
			}
			if len(e.Digest) > 0 {
				e.Digest[0] ^= 0xff
			}
		}
	}
}

func traceValueBytes(v reflect.Value) [][]byte {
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
	walk(v)
	return out
}

type traceCaptureTransport struct {
	inner transport.TPM
	raw   [][]byte
}

func (t *traceCaptureTransport) Send(cmd []byte) ([]byte, error) {
	resp, err := t.inner.Send(cmd)
	t.raw = append(t.raw, append([]byte(nil), resp...))
	return resp, err
}

func TestTraceOffOnDeterministic(t *testing.T) {
	run := func(trace bool) (raw [][]byte, events []tpmsim.Event, clockCalls, reads, bytesRead int, page inspect.Page, traceState string) {
		clock := &traceClock{now: time.Date(2034, 4, 4, 4, 4, 4, 0, time.UTC)}
		rng := &traceRand{r: newFixedRand()}
		b := tpmsim.NewBuilder().With(
			tpmsim.WithSeed([]byte("trace-off-on")),
			tpmsim.WithClock(clock.Now),
			tpmsim.WithRand(rng),
		)
		if trace {
			b.Trace(128)
		}
		s, err := b.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		tr := &traceCaptureTransport{inner: s.Transport()}
		onlyCap := func(r tpmsim.Request) bool { return r.Command == tpm2.TPMCCGetCapability }
		removeJump := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultClockJump, Delay: 750 * time.Millisecond, Match: onlyCap})
		defer removeJump()
		removeRetry := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultRetry, Times: 1, Match: onlyCap})
		defer removeRetry()

		_, _ = (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr)
		_, _ = (tpm2.GetCapability{
			Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTManufacturer), PropertyCount: 1,
		}).Execute(tr)
		if _, err := (tpm2.GetCapability{
			Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTManufacturer), PropertyCount: 1,
		}).Execute(tr); err != nil {
			t.Fatalf("second GetCapability: %v", err)
		}
		srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
		named := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}
		cr, err := (tpm2.Create{
			ParentHandle: named,
			InPublic:     tpm2.New2B(signTemplate(tpm2.TPMAlgECC)),
		}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := (tpm2.Load{ParentHandle: named, InPrivate: cr.OutPrivate, InPublic: cr.OutPublic}).Execute(tr); err != nil {
			t.Fatal(err)
		}
		ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
		policySecretEndorsement(t, tr, ps)
		if _, err := (tpm2.PCRExtend{
			PCRHandle: tpm2.TPMHandle(0),
			Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{
				{HashAlg: tpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{0xab}, 32)},
			}},
		}).Execute(tr); err != nil {
			t.Fatal(err)
		}
		idx := tpm2.TPMHandle(0x015000B0)
		nvPub := tpm2.TPMSNVPublic{
			NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
			Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true},
			DataSize:   4,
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
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: []byte{1, 2, 3, 4}},
		}).Execute(tr); err != nil {
			t.Fatal(err)
		}

		events = s.Events()
		clockCalls = clock.count()
		reads, bytesRead = rng.counts()
		if trace {
			page, err = s.TraceAfter(0, 0)
			if err != nil {
				t.Fatalf("TraceAfter: %v", err)
			}
			traceState = "enabled"
		} else {
			_, err = s.TraceAfter(0, 0)
			if errors.Is(err, inspect.ErrDisabled) {
				traceState = "disabled"
			} else {
				traceState = "unexpected"
			}
		}
		return tr.raw, events, clockCalls, reads, bytesRead, page, traceState
	}

	rawOff, evOff, clkOff, rdOff, byOff, _, stateOff := run(false)
	rawOn, evOn, clkOn, rdOn, byOn, pageOn, stateOn := run(true)
	if stateOff != "disabled" || stateOn != "enabled" {
		t.Fatalf("trace states = %q/%q", stateOff, stateOn)
	}
	if len(rawOff) != len(rawOn) {
		t.Fatalf("response counts = %d/%d", len(rawOff), len(rawOn))
	}
	for i := range rawOff {
		if !bytes.Equal(rawOff[i], rawOn[i]) {
			t.Fatalf("response %d differs off/on: %x vs %x", i, rawOff[i], rawOn[i])
		}
	}
	if !reflect.DeepEqual(evOff, evOn) {
		t.Fatalf("events differ off/on: %+v vs %+v", evOff, evOn)
	}
	if clkOff != clkOn || rdOff != rdOn || byOff != byOn {
		t.Fatalf("call counts differ off/on: clock %d/%d rand reads %d/%d bytes %d/%d", clkOff, clkOn, rdOff, rdOn, byOff, byOn)
	}
	if len(pageOn.Records) != len(rawOn) {
		t.Fatalf("trace records = %d, want one per dispatched frame (%d)", len(pageOn.Records), len(rawOn))
	}
	capRec := pageOn.Records[1]
	if capRec.CommandName != "TPM2_GetCapability" || len(capRec.Faults) != 2 ||
		capRec.Faults[0] != tpmsim.FaultClockJump || capRec.Faults[1] != tpmsim.FaultRetry {
		t.Fatalf("fault-labeled record = %+v", capRec)
	}
	if len(evOn) < 2 || evOn[0].Kind != tpmsim.FaultClockJump || evOn[1].Kind != tpmsim.FaultRetry {
		t.Fatalf("event order = %+v", evOn)
	}
	seen := map[string]bool{}
	for _, rec := range pageOn.Records {
		for _, e := range rec.Effects {
			seen[e.Kind] = true
		}
	}
	for _, kind := range []string{
		inspect.EffectAllocated, inspect.EffectCreated, inspect.EffectPolicyDigest,
		inspect.EffectPCR, inspect.EffectNVDefined, inspect.EffectNVWritten,
	} {
		if !seen[kind] {
			t.Fatalf("trace missing %q effect; saw %v", kind, seen)
		}
	}
}

func BenchmarkTraceDispatch(b *testing.B) {
	cmd := traceFrame(0x8001, tpm2.TPMCCShutdown, 0, 0)
	for _, enabled := range []bool{false, true} {
		name := "disabled"
		if enabled {
			name = "enabled"
		}
		b.Run(name, func(b *testing.B) {
			builder := tpmsim.NewBuilder().With(
				tpmsim.WithSeed([]byte("bench-trace")),
				tpmsim.WithClock(func() time.Time { return time.Unix(1700000050, 0).UTC() }),
			)
			if enabled {
				builder.Trace(64)
			}
			s, err := builder.Open()
			if err != nil {
				b.Fatal(err)
			}
			defer s.Close()
			tr := s.Transport()
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := tr.Send(cmd); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
