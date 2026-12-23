package conformance_test

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"hash"
	"sync"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

// Native fuzz targets for the wire parser, host/command lifecycle transitions
// and local event commands. The ECC fixture image is manufactured once and
// each iteration reopens that image, so the fuzz loop never creates keys.
const (
	fuzzFixtureSeed       = "tpmsim-fuzz-protocol-fixture-v1"
	fuzzPCRStartupCounter = 21
	fuzzTraceWire         = 4
	fuzzTraceEvent        = 8
	fuzzTraceLifecycle    = 32
	fuzzMaxWireInput      = 4096 + 16
	fuzzMaxEventInput     = 1 + 4 + 1025
	fuzzMaxLifecycleOps   = 8
)

type fuzzStreamRand struct{ next byte }

func (r *fuzzStreamRand) Read(p []byte) (int, error) {
	for i := range p {
		r.next++
		p[i] = r.next
	}
	return len(p), nil
}

var (
	fuzzFixtureOnce  sync.Once
	fuzzFixtureBytes []byte
	fuzzFixtureErr   error
)

func fuzzFixtureImage() ([]byte, error) {
	fuzzFixtureOnce.Do(func() {
		b := tpmsim.NewBuilder().
			Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
			With(
				tpmsim.WithSeed([]byte(fuzzFixtureSeed)),
				tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}),
				tpmsim.WithRand(&fuzzStreamRand{}),
			)
		s, err := b.Open()
		if err != nil {
			fuzzFixtureErr = err
			return
		}
		if err := s.Close(); err != nil {
			fuzzFixtureErr = err
			return
		}
		img, err := s.State()
		if err != nil {
			fuzzFixtureErr = err
			return
		}
		fuzzFixtureBytes = append([]byte(nil), img...)
	})
	return fuzzFixtureBytes, fuzzFixtureErr
}

func fuzzOpen(t testing.TB, traceCap int, state []byte) *tpmsim.TPM {
	t.Helper()
	if state == nil {
		img, err := fuzzFixtureImage()
		if err != nil {
			t.Fatalf("fixture image: %v", err)
		}
		state = img
	}
	b := tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
		With(
			tpmsim.WithRand(&fuzzStreamRand{}),
			tpmsim.WithState(state),
		)
	if traceCap > 0 {
		b.Trace(traceCap)
	}
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Open(fixture): %v", err)
	}
	return s
}

// fuzzCheckResponse enforces the common response-header invariant: every
// dispatch returns a complete frame whose size field equals its length, whose
// tag is one of the two TPM tags, and whose error responses are bare 10-byte
// headers. Successful session responses always carry parameterSize.
func fuzzCheckResponse(t testing.TB, resp []byte) uint32 {
	t.Helper()
	if len(resp) < 10 {
		t.Fatalf("response too short: %d bytes", len(resp))
	}
	tag := binary.BigEndian.Uint16(resp[0:2])
	size := binary.BigEndian.Uint32(resp[2:6])
	if size != uint32(len(resp)) {
		t.Fatalf("response size field %d, frame length %d", size, len(resp))
	}
	if tag != uint16(tpm2.TPMSTNoSessions) && tag != uint16(tpm2.TPMSTSessions) {
		t.Fatalf("response tag 0x%x", tag)
	}
	rc := binary.BigEndian.Uint32(resp[6:10])
	if rc != 0 {
		if tag != uint16(tpm2.TPMSTNoSessions) || len(resp) != 10 {
			t.Fatalf("error response rc=0x%x tag=0x%x len=%d", rc, tag, len(resp))
		}
	} else if tag == uint16(tpm2.TPMSTSessions) && len(resp) < 14 {
		t.Fatalf("session success response too short: %d bytes", len(resp))
	}
	return rc
}

func fuzzSend(t testing.TB, s *tpmsim.TPM, cmd []byte) (uint32, []byte) {
	t.Helper()
	resp, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(%d bytes): %v", len(cmd), err)
	}
	return fuzzCheckResponse(t, resp), resp
}

func fuzzFrame(tag uint16, cc tpm2.TPMCC, body ...byte) []byte {
	out := make([]byte, 10+len(body))
	binary.BigEndian.PutUint16(out[0:2], tag)
	binary.BigEndian.PutUint32(out[2:6], uint32(len(out)))
	binary.BigEndian.PutUint32(out[6:10], uint32(cc))
	copy(out[10:], body)
	return out
}

func fuzzAppendPassword(dst []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(tpm2.TPMRSPW))
	dst = binary.BigEndian.AppendUint16(dst, 0) // nonce
	dst = append(dst, 0)                        // attributes
	dst = binary.BigEndian.AppendUint16(dst, 0) // auth value
	return dst
}

func fuzzPasswordFrame(cc tpm2.TPMCC, handles []uint32, sessions int, params []byte) []byte {
	var body []byte
	for _, h := range handles {
		body = binary.BigEndian.AppendUint32(body, h)
	}
	var auth []byte
	for range sessions {
		auth = fuzzAppendPassword(auth)
	}
	body = binary.BigEndian.AppendUint32(body, uint32(len(auth)))
	body = append(body, auth...)
	body = append(body, params...)
	return fuzzFrame(uint16(tpm2.TPMSTSessions), cc, body...)
}

func fuzzEventParams(data []byte) []byte {
	out := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(out[:2], uint16(len(data)))
	copy(out[2:], data)
	return out
}

func fuzzGetCapabilityParams(cap tpm2.TPMCap, property, count uint32) []byte {
	var p []byte
	p = binary.BigEndian.AppendUint32(p, uint32(cap))
	p = binary.BigEndian.AppendUint32(p, property)
	p = binary.BigEndian.AppendUint32(p, count)
	return p
}

func fuzzSessionParams(t testing.TB, resp []byte) []byte {
	t.Helper()
	if len(resp) < 14 || binary.BigEndian.Uint16(resp[0:2]) != uint16(tpm2.TPMSTSessions) {
		t.Fatalf("response is not a session response: %x", resp)
	}
	n := binary.BigEndian.Uint32(resp[10:14])
	if n > uint32(len(resp)-14) {
		t.Fatalf("response parameterSize %d exceeds body %d", n, len(resp)-14)
	}
	return resp[14 : 14+n]
}

// fuzzTraceStep checks that each command/lifecycle action contributes exactly
// one trace record at the next cursor, with matching lengths and response code.
// The lifecycle target keeps the ring larger than its bounded action count, so
// an expired cursor is always a failure.
func fuzzTraceStep(t testing.TB, s *tpmsim.TPM, cursor *uint64, kind, lifecycle string, reqLen, respLen int, rc uint32) inspect.Record {
	t.Helper()
	page, err := s.TraceAfter(*cursor, 0)
	if err != nil {
		t.Fatalf("TraceAfter(%d): %v", *cursor, err)
	}
	if !page.Enabled || page.Expired {
		t.Fatalf("trace page after cursor %d: enabled=%v expired=%v", *cursor, page.Enabled, page.Expired)
	}
	if page.LatestCursor != *cursor+1 || len(page.Records) != 1 {
		t.Fatalf("trace after cursor %d: latest=%d records=%d", *cursor, page.LatestCursor, len(page.Records))
	}
	rec := page.Records[0]
	if rec.Cursor != *cursor+1 || rec.Kind != kind || rec.Lifecycle != lifecycle {
		t.Fatalf("trace record after cursor %d: %+v", *cursor, rec)
	}
	if rec.RequestLen != reqLen || rec.ResponseLen != respLen || rec.RC != rc {
		t.Fatalf("trace lengths/rc = %d/%d/0x%x, want %d/%d/0x%x",
			rec.RequestLen, rec.ResponseLen, rec.RC, reqLen, respLen, rc)
	}
	*cursor = page.LatestCursor
	return rec
}

func fuzzSnap(t testing.TB, s *tpmsim.TPM) inspect.Snapshot {
	t.Helper()
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	return snap
}

var fuzzBanks = [...]tpm2.TPMAlgID{
	tpm2.TPMAlgSHA1,
	tpm2.TPMAlgSHA256,
	tpm2.TPMAlgSHA384,
	tpm2.TPMAlgSHA512,
}

func fuzzDigestSize(alg tpm2.TPMAlgID) int {
	switch alg {
	case tpm2.TPMAlgSHA1:
		return sha1.Size
	case tpm2.TPMAlgSHA256:
		return sha256.Size
	case tpm2.TPMAlgSHA384:
		return sha512.Size384
	case tpm2.TPMAlgSHA512:
		return sha512.Size
	}
	return 0
}

func fuzzDigest(alg tpm2.TPMAlgID, parts ...[]byte) []byte {
	var h hash.Hash
	switch alg {
	case tpm2.TPMAlgSHA1:
		h = sha1.New()
	case tpm2.TPMAlgSHA256:
		h = sha256.New()
	case tpm2.TPMAlgSHA384:
		h = sha512.New384()
	case tpm2.TPMAlgSHA512:
		h = sha512.New()
	default:
		return nil
	}
	for _, part := range parts {
		_, _ = h.Write(part)
	}
	return h.Sum(nil)
}

func fuzzPCRValue(alg tpm2.TPMAlgID, idx int) []byte {
	v := make([]byte, fuzzDigestSize(alg))
	if idx >= 17 && idx <= 22 {
		for i := range v {
			v[i] = 0xff
		}
	}
	return v
}

func fuzzAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func fuzzRequirePCRState(t testing.TB, snap inspect.Snapshot, wantCounter uint32, extendIdx int, eventData []byte) {
	t.Helper()
	if snap.Startup.PCRUpdateCounter != wantCounter {
		t.Fatalf("PCR update counter = %d, want %d", snap.Startup.PCRUpdateCounter, wantCounter)
	}
	if len(snap.Startup.PCRs) != len(fuzzBanks)*24 {
		t.Fatalf("snapshot has %d PCR values, want %d", len(snap.Startup.PCRs), len(fuzzBanks)*24)
	}
	for _, p := range snap.Startup.PCRs {
		alg := tpm2.TPMAlgID(p.Bank)
		want := fuzzPCRValue(alg, p.Index)
		if p.Index == extendIdx {
			want = fuzzDigest(alg, want, fuzzDigest(alg, eventData))
		}
		if !bytes.Equal(p.Value, want) {
			t.Fatalf("PCR bank %#x index %d = %x, want %x", p.Bank, p.Index, p.Value, want)
		}
	}
}

func fuzzRequireStartupCleared(t testing.TB, snap inspect.Snapshot) {
	t.Helper()
	fuzzRequireRebuilt(t, snap, fuzzPCRStartupCounter)
}

func fuzzRequireRebuilt(t testing.TB, snap inspect.Snapshot, generation uint32) {
	t.Helper()
	if len(snap.Startup.Objects) != 0 || len(snap.Startup.Sessions) != 0 || len(snap.Startup.SavedSessions) != 0 {
		t.Fatalf("startup state not cleared: objects=%d sessions=%d saved=%d",
			len(snap.Startup.Objects), len(snap.Startup.Sessions), len(snap.Startup.SavedSessions))
	}
	fuzzRequirePCRState(t, snap, generation, -1, nil)
}

func fuzzRequireEventDigests(t testing.TB, params, data []byte) {
	t.Helper()
	if len(params) < 4 {
		t.Fatalf("event digest list too short: %x", params)
	}
	count := binary.BigEndian.Uint32(params[:4])
	if count != uint32(len(fuzzBanks)) {
		t.Fatalf("event returned %d digests, want %d", count, len(fuzzBanks))
	}
	off := 4
	for _, alg := range fuzzBanks {
		size := fuzzDigestSize(alg)
		if len(params)-off < 2+size {
			t.Fatalf("event digest for %#x truncated", uint16(alg))
		}
		gotAlg := tpm2.TPMAlgID(binary.BigEndian.Uint16(params[off : off+2]))
		off += 2
		got := params[off : off+size]
		off += size
		want := fuzzDigest(alg, data)
		if gotAlg != alg || !bytes.Equal(got, want) {
			t.Fatalf("event digest %#x = %x, want %#x %x", uint16(gotAlg), got, uint16(alg), want)
		}
	}
	if off != len(params) {
		t.Fatalf("event digest list has %d trailing bytes", len(params)-off)
	}
}

// FuzzWireProtocol feeds bounded, truncated and malformed frames to a freshly
// opened fixture TPM. Command codes are normalised to supported benign
// commands so arbitrary bytes exercise the frame/parameter parser without
// inventing unsupported commands. Invariants: valid response header, exact
// request/response lengths in one trace record, no panic.
func FuzzWireProtocol(f *testing.F) {
	getCap := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCGetCapability,
		fuzzGetCapabilityParams(tpm2.TPMCapPCRs, 0, 1)...)
	hashData := []byte("abc")
	var hashParams []byte
	hashParams = binary.BigEndian.AppendUint16(hashParams, uint16(len(hashData)))
	hashParams = append(hashParams, hashData...)
	hashParams = binary.BigEndian.AppendUint16(hashParams, uint16(tpm2.TPMAlgSHA256))
	hashParams = binary.BigEndian.AppendUint32(hashParams, uint32(tpm2.TPMRHOwner))
	hashFrame := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCHash, hashParams...)
	pcrReadParams := binary.BigEndian.AppendUint32(nil, 1)
	pcrReadParams = binary.BigEndian.AppendUint16(pcrReadParams, uint16(tpm2.TPMAlgSHA256))
	pcrReadParams = append(pcrReadParams, 3, 0, 0, 1)
	seeds := [][]byte{
		{},
		{0x80, 0x01, 0x00},
		{0x80, 0x01, 0x00, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01},
		fuzzFrame(0x8003, tpm2.TPMCCGetCapability, fuzzGetCapabilityParams(tpm2.TPMCapPCRs, 0, 1)...),
		getCap,
		append(append([]byte(nil), getCap...), 0x00), // length mismatch
		fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCGetRandom, 0, 4),
		hashFrame,
		fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCPCRRead, pcrReadParams...),
		fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCShutdown, 0, 0),
		fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCStartup, 0, 0),
		fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCGetTestResult),
		fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCReadClock),
		fuzzPasswordFrame(tpm2.TPMCCPCREvent, []uint32{16}, 1, fuzzEventParams([]byte("wire-event"))),
		fuzzPasswordFrame(tpm2.TPMCCPCRReset, []uint32{16}, 1, nil),
		make([]byte, 4097),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > fuzzMaxWireInput {
			return
		}
		cmd := append([]byte(nil), raw...)
		if len(cmd) >= 10 {
			cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
			allowed := false
			for _, known := range fuzzWireCommands {
				if cc == known {
					allowed = true
					break
				}
			}
			if !allowed {
				cc = fuzzWireCommands[int(raw[0])%len(fuzzWireCommands)]
				binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
			}
		}
		s := fuzzOpen(t, fuzzTraceWire, nil)
		rc, resp := fuzzSend(t, s, cmd)
		var cursor uint64
		fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
	})
}

var fuzzWireCommands = [...]tpm2.TPMCC{
	tpm2.TPMCCStartup,
	tpm2.TPMCCShutdown,
	tpm2.TPMCCGetCapability,
	tpm2.TPMCCReadClock,
	tpm2.TPMCCGetTestResult,
	tpm2.TPMCCSelfTest,
	tpm2.TPMCCIncrementalSelfTest,
	tpm2.TPMCCGetRandom,
	tpm2.TPMCCHash,
	tpm2.TPMCCPCRRead,
	tpm2.TPMCCPCREvent,
	tpm2.TPMCCPCRReset,
	tpm2.TPMCCPCRExtend,
	tpm2.TPMCCFlushContext,
}

// FuzzCommandLifecycle drives a bounded sequence of supported benign commands
// and host transitions on one fixture open. Invariants: Reset, Restart and a
// successful Startup(CLEAR) clear transient objects/sessions and restore every
// PCR to its startup value; Shutdown(CLEAR) blocks commands until Startup with
// TPM_RC_INITIALIZE; Close makes commands return ErrClosed and reopening the
// frozen image restores the ECC fixture with fresh startup state. Every action
// adds exactly one trace record.
func FuzzCommandLifecycle(f *testing.F) {
	seeds := [][]byte{
		{0},
		{1},
		{2},
		{3},
		{3, 2},
		{6, 0},
		{4, 0},
		{4, 5, 1},
		{7, 0},
		{6, 7, 4},
		{6, 4, 5, 1, 0, 2, 3},
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		s := fuzzOpen(t, fuzzTraceLifecycle, nil)
		var cursor uint64
		reopened := false
		n := min(len(data), fuzzMaxLifecycleOps)
		for i := 0; i < n; i++ {
			switch data[i] % 8 {
			case 0: // host Reset
				if err := s.Reset(); err != nil {
					t.Fatalf("Reset: %v", err)
				}
				fuzzTraceStep(t, s, &cursor, inspect.RecordLifecycle, inspect.LifecycleReset, 0, 0, 0)
				fuzzRequireStartupCleared(t, fuzzSnap(t, s))
			case 1: // host Restart
				prior := fuzzSnap(t, s).Startup.PCRUpdateCounter
				if err := s.Restart(); err != nil {
					t.Fatalf("Restart: %v", err)
				}
				fuzzTraceStep(t, s, &cursor, inspect.RecordLifecycle, inspect.LifecycleRestart, 0, 0, 0)
				fuzzRequireRebuilt(t, fuzzSnap(t, s), prior+fuzzPCRStartupCounter)
			case 2: // command Startup(CLEAR)
				cmd := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCStartup, 0, 0)
				rc, resp := fuzzSend(t, s, cmd)
				rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
				if len(rec.Effects) != 0 {
					t.Fatalf("Startup trace effects = %+v", rec.Effects)
				}
				if rc == 0 {
					fuzzRequireStartupCleared(t, fuzzSnap(t, s))
				} else if rc != uint32(tpm2.TPMRCInitialize) {
					t.Fatalf("Startup(CLEAR) rc=0x%x", rc)
				}
			case 3: // command Shutdown(CLEAR)
				cmd := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCShutdown, 0, 0)
				rc, resp := fuzzSend(t, s, cmd)
				rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
				if rc == 0 {
					if len(rec.Effects) != 1 || rec.Effects[0].Kind != inspect.EffectShutdownClear {
						t.Fatalf("Shutdown trace effects = %+v", rec.Effects)
					}
					if snap := fuzzSnap(t, s); snap.Persistent.Shutdown != 1 {
						t.Fatalf("Shutdown marker = %d, want 1", snap.Persistent.Shutdown)
					}
					probe := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCGetCapability,
						fuzzGetCapabilityParams(tpm2.TPMCapPCRs, 0, 1)...)
					prc, presp := fuzzSend(t, s, probe)
					fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(probe), len(presp), prc)
					if prc != uint32(tpm2.TPMRCInitialize) {
						t.Fatalf("command after Shutdown rc=0x%x, want TPM_RC_INITIALIZE", prc)
					}
				} else {
					if rc != uint32(tpm2.TPMRCInitialize) {
						t.Fatalf("Shutdown(CLEAR) rc=0x%x", rc)
					}
					if len(rec.Effects) != 0 {
						t.Fatalf("refused Shutdown trace effects = %+v", rec.Effects)
					}
				}
			case 4: // event PCR extension
				eventData := []byte{data[i], byte(i)}
				cmd := fuzzPasswordFrame(tpm2.TPMCCPCREvent, []uint32{16}, 1, fuzzEventParams(eventData))
				rc, resp := fuzzSend(t, s, cmd)
				rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
				if rc == 0 {
					if len(rec.Effects) != len(fuzzBanks) {
						t.Fatalf("PCR_Event trace effects = %d, want %d", len(rec.Effects), len(fuzzBanks))
					}
					for j, alg := range fuzzBanks {
						e := rec.Effects[j]
						if e.Kind != inspect.EffectPCR || e.PCRIndex != 16 || tpm2.TPMAlgID(e.Bank) != alg {
							t.Fatalf("PCR_Event effect %d = %+v", j, e)
						}
					}
				} else {
					if rc != uint32(tpm2.TPMRCInitialize) || len(rec.Effects) != 0 {
						t.Fatalf("refused PCR_Event rc=0x%x effects=%+v", rc, rec.Effects)
					}
				}
			case 5: // resettable PCR16 reset
				cmd := fuzzPasswordFrame(tpm2.TPMCCPCRReset, []uint32{16}, 1, nil)
				rc, resp := fuzzSend(t, s, cmd)
				rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
				if rc == 0 {
					if len(rec.Effects) != len(fuzzBanks) {
						t.Fatalf("PCR_Reset trace effects = %d, want %d", len(rec.Effects), len(fuzzBanks))
					}
					for j, alg := range fuzzBanks {
						e := rec.Effects[j]
						if e.Kind != inspect.EffectPCR || e.PCRIndex != 16 || tpm2.TPMAlgID(e.Bank) != alg || !fuzzAllZero(e.Digest) {
							t.Fatalf("PCR_Reset effect %d = %+v", j, e)
						}
					}
					snap := fuzzSnap(t, s)
					for _, p := range snap.Startup.PCRs {
						if p.Index == 16 && !fuzzAllZero(p.Value) {
							t.Fatalf("PCR16 bank %#x not reset: %x", p.Bank, p.Value)
						}
					}
				} else if rc != uint32(tpm2.TPMRCInitialize) || len(rec.Effects) != 0 {
					t.Fatalf("refused PCR_Reset rc=0x%x effects=%+v", rc, rec.Effects)
				}
			case 6: // allocate a transient hash sequence object
				params := []byte{0, 0}
				params = binary.BigEndian.AppendUint16(params, uint16(tpm2.TPMAlgSHA256))
				cmd := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCHashSequenceStart, params...)
				rc, resp := fuzzSend(t, s, cmd)
				rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
				if rc == 0 {
					if len(resp) < 14 || len(rec.Effects) != 1 || rec.Effects[0].Kind != inspect.EffectAllocated {
						t.Fatalf("HashSequenceStart response=%x effects=%+v", resp, rec.Effects)
					}
					handle := binary.BigEndian.Uint32(resp[10:14])
					if rec.Effects[0].Handle != handle {
						t.Fatalf("allocated handle %#x, response handle %#x", rec.Effects[0].Handle, handle)
					}
					found := false
					for _, o := range fuzzSnap(t, s).Startup.Objects {
						if o.Handle == handle {
							found = true
						}
					}
					if !found {
						t.Fatalf("sequence handle %#x not in snapshot objects", handle)
					}
				} else {
					if (rc != uint32(tpm2.TPMRCInitialize) && rc != uint32(tpm2.TPMRCObjectMemory)) || len(rec.Effects) != 0 {
						t.Fatalf("HashSequenceStart rc=0x%x effects=%+v", rc, rec.Effects)
					}
				}
			case 7: // Close and reopen the frozen image (bounded to once)
				if reopened {
					continue
				}
				reopened = true
				if err := s.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				fuzzTraceStep(t, s, &cursor, inspect.RecordLifecycle, inspect.LifecycleClose, 0, 0, 0)
				probe := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCGetCapability,
					fuzzGetCapabilityParams(tpm2.TPMCapPCRs, 0, 1)...)
				if _, err := s.Transport().Send(probe); !errors.Is(err, tpmsim.ErrClosed) {
					t.Fatalf("Send after Close: %v, want ErrClosed", err)
				}
				if err := s.Reset(); !errors.Is(err, tpmsim.ErrClosed) {
					t.Fatalf("Reset after Close: %v, want ErrClosed", err)
				}
				if err := s.Restart(); !errors.Is(err, tpmsim.ErrClosed) {
					t.Fatalf("Restart after Close: %v, want ErrClosed", err)
				}
				frozen, err := s.State()
				if err != nil || len(frozen) == 0 {
					t.Fatalf("State after Close: len=%d err=%v", len(frozen), err)
				}
				cursor = 0
				s = fuzzOpen(t, fuzzTraceLifecycle, frozen)
				snap := fuzzSnap(t, s)
				if snap.Instance.Closed {
					t.Fatal("reopened TPM snapshot reports Closed")
				}
				fuzzRequireStartupCleared(t, snap)
				if len(snap.Persistent.EKs) != 1 || snap.Persistent.EKs[0].Alg != inspect.EKECCP256 {
					t.Fatalf("reopened fixture EKs = %+v, want one ECC P-256", snap.Persistent.EKs)
				}
				page, err := s.TraceAfter(0, 0)
				if err != nil {
					t.Fatalf("TraceAfter on reopen: %v", err)
				}
				if !page.Enabled || page.Closed || page.LatestCursor != 0 || len(page.Records) != 0 {
					t.Fatalf("reopened trace page = %+v", page)
				}
			}
		}
	})
}

func fuzzEventSeed(mode byte, handle tpm2.TPMHandle, data []byte) []byte {
	out := make([]byte, 0, 5+len(data))
	out = append(out, mode)
	out = binary.BigEndian.AppendUint32(out, uint32(handle))
	return append(out, data...)
}

// FuzzEventHandling fuzzes local event commands on the fixture: PCR_Event and
// EventSequenceComplete digests/extensions, PCR_Reset, and a truncated event
// frame. Invariants: the response header is well formed; success digests match
// each bank's hash of the event bytes; TPM_RH_NULL leaves PCRs alone; a real
// PCR handle extends exactly the four allocated banks and records matching PCR
// trace effects; failures and truncated frames leave startup PCR state clear.
func FuzzEventHandling(f *testing.F) {
	seeds := [][]byte{
		{},
		fuzzEventSeed(0, tpm2.TPMRHNull, nil),
		fuzzEventSeed(0, 7, []byte("event")),
		fuzzEventSeed(0, 16, bytes.Repeat([]byte{0x5a}, 1024)),
		fuzzEventSeed(0, 7, bytes.Repeat([]byte{0x5a}, 1025)),
		fuzzEventSeed(0, 17, []byte("locality")),
		fuzzEventSeed(1, 1, []byte("truncated")),
		fuzzEventSeed(1, 16, []byte("truncated")),
		fuzzEventSeed(2, 16, nil),
		fuzzEventSeed(2, 7, nil),
		fuzzEventSeed(2, tpm2.TPMRHNull, nil),
		fuzzEventSeed(3, 16, []byte("sequence-event")),
		fuzzEventSeed(3, tpm2.TPMRHNull, []byte("sequence-event")),
		fuzzEventSeed(3, 17, []byte("locality")),
		[]byte{3, 0, 0, 0, 0},
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > fuzzMaxEventInput {
			return
		}
		var mode byte
		handle := tpm2.TPMRHNull
		var eventData []byte
		if len(raw) > 0 {
			mode = raw[0] % 4
			rest := raw[1:]
			if len(rest) >= 4 {
				handle = tpm2.TPMHandle(binary.BigEndian.Uint32(rest[:4]))
				eventData = rest[4:]
			} else {
				eventData = rest
			}
		}
		s := fuzzOpen(t, fuzzTraceEvent, nil)
		var cursor uint64
		switch mode {
		case 0: // TPM2_PCR_Event
			cmd := fuzzPasswordFrame(tpm2.TPMCCPCREvent, []uint32{uint32(handle)}, 1, fuzzEventParams(eventData))
			rc, resp := fuzzSend(t, s, cmd)
			rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
			if rc == 0 {
				fuzzRequireEventDigests(t, fuzzSessionParams(t, resp), eventData)
				if handle == tpm2.TPMRHNull {
					if len(rec.Effects) != 0 {
						t.Fatalf("PCR_Event(NULL) effects = %+v", rec.Effects)
					}
					fuzzRequireStartupCleared(t, fuzzSnap(t, s))
				} else {
					if handle > 23 {
						t.Fatalf("PCR_Event accepted handle %#x", uint32(handle))
					}
					if len(rec.Effects) != len(fuzzBanks) {
						t.Fatalf("PCR_Event effects = %d, want %d", len(rec.Effects), len(fuzzBanks))
					}
					for j, alg := range fuzzBanks {
						e := rec.Effects[j]
						want := fuzzDigest(alg, fuzzPCRValue(alg, int(handle)), fuzzDigest(alg, eventData))
						if e.Kind != inspect.EffectPCR || e.PCRIndex != int(handle) ||
							tpm2.TPMAlgID(e.Bank) != alg || !bytes.Equal(e.Digest, want) {
							t.Fatalf("PCR_Event effect %d = %+v, want bank %#x digest %x", j, e, uint16(alg), want)
						}
					}
					snap := fuzzSnap(t, s)
					fuzzRequirePCRState(t, snap, uint32(fuzzPCRStartupCounter+len(fuzzBanks)), int(handle), eventData)
				}
			} else {
				if len(rec.Effects) != 0 {
					t.Fatalf("refused PCR_Event effects = %+v", rec.Effects)
				}
				fuzzRequireStartupCleared(t, fuzzSnap(t, s))
			}
		case 1: // truncated PCR_Event wire frame
			cmd := fuzzPasswordFrame(tpm2.TPMCCPCREvent, []uint32{uint32(handle)}, 1, fuzzEventParams(eventData))
			cut := int(uint32(handle) % uint32(len(cmd)))
			cmd = cmd[:cut]
			rc, resp := fuzzSend(t, s, cmd)
			rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
			if rc == 0 || len(rec.Effects) != 0 {
				t.Fatalf("truncated PCR_Event rc=0x%x effects=%+v", rc, rec.Effects)
			}
			fuzzRequireStartupCleared(t, fuzzSnap(t, s))
		case 2: // TPM2_PCR_Reset
			cmd := fuzzPasswordFrame(tpm2.TPMCCPCRReset, []uint32{uint32(handle)}, 1, nil)
			rc, resp := fuzzSend(t, s, cmd)
			rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
			if rc == 0 {
				if handle != 16 && handle != 23 {
					t.Fatalf("PCR_Reset accepted handle %#x", uint32(handle))
				}
				if len(rec.Effects) != len(fuzzBanks) {
					t.Fatalf("PCR_Reset effects = %d, want %d", len(rec.Effects), len(fuzzBanks))
				}
				for j, alg := range fuzzBanks {
					e := rec.Effects[j]
					if e.Kind != inspect.EffectPCR || e.PCRIndex != int(handle) ||
						tpm2.TPMAlgID(e.Bank) != alg || !fuzzAllZero(e.Digest) {
						t.Fatalf("PCR_Reset effect %d = %+v", j, e)
					}
				}
				fuzzRequirePCRState(t, fuzzSnap(t, s), fuzzPCRStartupCounter+1, -1, nil)
			} else {
				if len(rec.Effects) != 0 {
					t.Fatalf("refused PCR_Reset effects = %+v", rec.Effects)
				}
				fuzzRequireStartupCleared(t, fuzzSnap(t, s))
			}
		case 3: // event sequence completion
			startParams := []byte{0, 0}
			startParams = binary.BigEndian.AppendUint16(startParams, uint16(tpm2.TPMAlgNull))
			startCmd := fuzzFrame(uint16(tpm2.TPMSTNoSessions), tpm2.TPMCCHashSequenceStart, startParams...)
			rc, resp := fuzzSend(t, s, startCmd)
			rec := fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(startCmd), len(resp), rc)
			if rc != 0 || len(resp) < 14 {
				t.Fatalf("HashSequenceStart rc=0x%x response=%x", rc, resp)
			}
			seqHandle := binary.BigEndian.Uint32(resp[10:14])
			if len(rec.Effects) != 1 || rec.Effects[0].Kind != inspect.EffectAllocated ||
				rec.Effects[0].Handle != seqHandle {
				t.Fatalf("HashSequenceStart effects = %+v, handle %#x", rec.Effects, seqHandle)
			}
			cmd := fuzzPasswordFrame(tpm2.TPMCCEventSequenceComplete,
				[]uint32{uint32(handle), seqHandle}, 2, fuzzEventParams(eventData))
			rc, resp = fuzzSend(t, s, cmd)
			rec = fuzzTraceStep(t, s, &cursor, inspect.RecordCommand, "", len(cmd), len(resp), rc)
			if rc == 0 {
				fuzzRequireEventDigests(t, fuzzSessionParams(t, resp), eventData)
				if handle == tpm2.TPMRHNull {
					if len(rec.Effects) != 1 || rec.Effects[0].Kind != inspect.EffectFlushed ||
						rec.Effects[0].Handle != seqHandle {
						t.Fatalf("EventSequenceComplete(NULL) effects = %+v", rec.Effects)
					}
					fuzzRequireStartupCleared(t, fuzzSnap(t, s))
				} else {
					if handle > 23 {
						t.Fatalf("EventSequenceComplete accepted handle %#x", uint32(handle))
					}
					if len(rec.Effects) != len(fuzzBanks)+1 {
						t.Fatalf("EventSequenceComplete effects = %d, want %d", len(rec.Effects), len(fuzzBanks)+1)
					}
					for j, alg := range fuzzBanks {
						e := rec.Effects[j]
						want := fuzzDigest(alg, fuzzPCRValue(alg, int(handle)), fuzzDigest(alg, eventData))
						if e.Kind != inspect.EffectPCR || e.PCRIndex != int(handle) ||
							tpm2.TPMAlgID(e.Bank) != alg || !bytes.Equal(e.Digest, want) {
							t.Fatalf("EventSequenceComplete effect %d = %+v, want bank %#x digest %x", j, e, uint16(alg), want)
						}
					}
					last := rec.Effects[len(fuzzBanks)]
					if last.Kind != inspect.EffectFlushed || last.Handle != seqHandle {
						t.Fatalf("EventSequenceComplete flush effect = %+v", last)
					}
					snap := fuzzSnap(t, s)
					fuzzRequirePCRState(t, snap, uint32(fuzzPCRStartupCounter+len(fuzzBanks)), int(handle), eventData)
					if len(snap.Startup.Objects) != 0 {
						t.Fatalf("EventSequenceComplete left %d objects", len(snap.Startup.Objects))
					}
				}
			} else {
				if len(rec.Effects) != 0 {
					t.Fatalf("refused EventSequenceComplete effects = %+v", rec.Effects)
				}
				snap := fuzzSnap(t, s)
				fuzzRequirePCRState(t, snap, fuzzPCRStartupCounter, -1, nil)
				if len(snap.Startup.Objects) != 1 || snap.Startup.Objects[0].Handle != seqHandle {
					t.Fatalf("failed EventSequenceComplete objects = %+v, want handle %#x", snap.Startup.Objects, seqHandle)
				}
			}
		}
	})
}
