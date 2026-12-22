package tpmsim

import (
	"encoding/binary"
	"time"

	"example.org/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

// Bounds on per-record data. Normal commands stay far below these limits; the
// fixed arrays keep the ring compact and prevent unbounded entry content.
const (
	maxTraceHandles     = 4
	maxTraceSessions    = 8
	maxTraceFaults      = 8
	maxTraceEffects     = 8
	maxTraceNameBytes   = 66 // nameAlg (2) + longest digest (64)
	maxTraceDigestBytes = 64
)

const (
	traceKindCommand uint8 = iota + 1
	traceKindLifecycle
)

const (
	traceEffectAllocated uint8 = iota + 1
	traceEffectCreated
	traceEffectFlushed
	traceEffectConsumed
	traceEffectContinued
	traceEffectPolicyDigest
	traceEffectPCR
	traceEffectNVDefined
	traceEffectNVUndefined
	traceEffectNVWritten
	traceEffectContextSaved
	traceEffectContextRestored
	traceEffectContextReleased
	traceEffectNVReadLocked
	traceEffectNVWriteLocked
	traceEffectShutdownClear
	traceEffectShutdownState
)

const (
	lifecycleReset   = inspect.LifecycleReset
	lifecycleRestart = inspect.LifecycleRestart
	lifecycleClose   = inspect.LifecycleClose
)

type traceSessionRef struct {
	handle   uint32
	lifetime uint64
}

type traceEffect struct {
	kind           uint8
	handle         uint32
	lifetime       uint64
	parentLifetime uint64
	hasName        bool
	nameLen        uint8
	name           [maxTraceNameBytes]byte
	hasDigest      bool
	digestLen      uint8
	digest         [maxTraceDigestBytes]byte
	bank           uint16
	pcrIndex       uint8
	nvIndex        uint32
	nvOffset       uint32
	nvLength       uint32
	nvSize         uint16
}

type traceRecord struct {
	cursor          uint64
	kind            uint8
	command         uint32
	commandName     string
	seq             uint64
	handles         [maxTraceHandles]uint32
	handleLifetimes [maxTraceHandles]uint64
	handleCount     uint8
	sessions        [maxTraceSessions]traceSessionRef
	sessionCount    uint8
	requestLen      int
	responseLen     int
	rc              uint32
	clockMS         uint64
	hostStartNS     int64
	hostDurationNS  int64
	faults          [maxTraceFaults]string
	faultCount      uint8
	effects         [maxTraceEffects]traceEffect
	effectCount     uint8
	truncated       bool
	hostTiming      bool
}

func setTraceBytes(dst []byte, src []byte) (uint8, bool) {
	if len(src) > len(dst) {
		copy(dst, src[:len(dst)])
		return uint8(len(dst)), true
	}
	copy(dst, src)
	return uint8(len(src)), false
}

func (r *traceRecord) addHandle(h uint32, lifetime uint64) {
	n := int(r.handleCount)
	if n >= len(r.handles) {
		r.truncated = true
		return
	}
	r.handles[n] = h
	r.handleLifetimes[n] = lifetime
	r.handleCount++
}

func (r *traceRecord) addSessionRef(handle uint32, lifetime uint64) {
	n := int(r.sessionCount)
	for i := 0; i < n; i++ {
		if r.sessions[i].handle == handle && r.sessions[i].lifetime == lifetime {
			return
		}
	}
	if n >= len(r.sessions) {
		r.truncated = true
		return
	}
	r.sessions[n] = traceSessionRef{handle: handle, lifetime: lifetime}
	r.sessionCount++
}

func (r *traceRecord) addFault(label string) {
	n := int(r.faultCount)
	if n >= len(r.faults) {
		r.truncated = true
		return
	}
	r.faults[n] = label
	r.faultCount++
}

func (r *traceRecord) addEffect(e traceEffect) {
	n := int(r.effectCount)
	if n >= len(r.effects) {
		r.truncated = true
		return
	}
	r.effects[n] = e
	r.effectCount++
}

// traceNowNS returns a nonnegative monotonic host offset from the trace origin.
func (s *TPM) traceNowNS() int64 {
	ns := time.Since(s.obs.traceOrigin).Nanoseconds()
	if ns < 0 {
		return 0
	}
	return ns
}

// traceBeginCommand reserves the next preallocated ring slot for one frame.
func (s *TPM) traceBeginCommand(cmd []byte) {
	if !s.obs.ring.Enabled() {
		return
	}
	slot := s.obs.ring.Reserve()
	*slot = traceRecord{
		kind:       traceKindCommand,
		requestLen: len(cmd),
	}
	if !s.obs.traceOrigin.IsZero() {
		slot.hostStartNS = s.traceNowNS()
	}
	if len(cmd) >= 10 {
		cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
		slot.command = uint32(cc)
		slot.commandName = commandName(cc)
	} else {
		slot.commandName = "malformed"
	}
	s.obs.active = slot
}

// traceFinish completes the active record and advances the ring cursor.
func (s *TPM) traceFinish(resp []byte) {
	rec := s.obs.active
	if rec == nil {
		return
	}
	rec.responseLen = len(resp)
	if len(resp) >= 10 {
		rec.rc = binary.BigEndian.Uint32(resp[6:10])
	}
	rec.clockMS = s.device.clockMS
	if !s.obs.traceOrigin.IsZero() {
		rec.hostTiming = true
		now := s.traceNowNS()
		if rec.kind == traceKindLifecycle {
			rec.hostStartNS = now
			rec.hostDurationNS = 0
		} else {
			rec.hostDurationNS = max(0, now-rec.hostStartNS)
		}
	}
	s.obs.active = nil
	rec.cursor = s.obs.ring.Commit()
}

// traceLifecycle records a host reset, restart or close separately from wire
// commands. It only runs on the successful path of those methods.
func (s *TPM) traceLifecycle(name string) {
	if !s.obs.ring.Enabled() || s.obs.active != nil {
		return
	}
	slot := s.obs.ring.Reserve()
	*slot = traceRecord{
		kind:        traceKindLifecycle,
		commandName: name,
		clockMS:     s.device.clockMS,
	}
	s.obs.active = slot
	s.traceFinish(nil)
}

// TraceAfter returns a detached page of retained trace records after cursor.
// A limit of zero or less returns every retained record after cursor. It
// returns inspect.ErrDisabled when tracing was not enabled at Open. After
// Close it returns the last retained view with Page.Closed set; it never
// advances the clock, draws randomness, encodes a state image or calls back
// into the device. Conversion happens after the TPM lock is released.
func (s *TPM) TraceAfter(cursor uint64, limit int) (inspect.Page, error) {
	s.mu.Lock()
	if !s.obs.ring.Enabled() {
		s.mu.Unlock()
		return inspect.Page{}, inspect.ErrDisabled
	}
	page, records := s.obs.tracePageLocked(cursor, limit, s.life.closed)
	s.mu.Unlock()
	return projectPage(page, records), nil
}

// tracePageLocked copies retained records in cursor order. closed is supplied
// explicitly by the device because observationState does not own lifecycle
// state. A caller may hold this copy across any number of writes or ring wraps.
func (o *observationState) tracePageLocked(cursor uint64, limit int, closed bool) (inspect.Page, []traceRecord) {
	ring := &o.ring
	records, missed := ring.After(cursor, limit)
	page := inspect.Page{
		Stream: o.stream, Enabled: true, Closed: closed,
		OldestCursor: ring.Oldest(), LatestCursor: ring.Latest(),
		Missed: missed, Expired: missed > 0,
	}
	return page, records
}
