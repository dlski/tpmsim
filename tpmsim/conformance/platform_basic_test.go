package conformance_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

// basicPlatformRand is a deterministic entropy source for the platform command
// tests. failAfter can force a draw to stop after a fixed number of bytes.
type basicPlatformRand struct {
	next      byte
	reads     int
	bytes     int
	fail      bool
	failAfter int // <0 disabled; otherwise fail after serving this many bytes
}

func newBasicPlatformRand() *basicPlatformRand {
	return &basicPlatformRand{failAfter: -1}
}

func (r *basicPlatformRand) Read(p []byte) (int, error) {
	if r.fail || r.failAfter == 0 {
		r.fail = true
		return 0, errors.New("basic platform entropy failure")
	}
	n := len(p)
	if r.failAfter > 0 && n > r.failAfter {
		n = r.failAfter
	}
	for i := 0; i < n; i++ {
		p[i] = r.next
		r.next++
	}
	if n > 0 {
		r.reads++
		r.bytes += n
	}
	if r.failAfter > 0 {
		r.failAfter -= n
	}
	return n, nil
}

func (r *basicPlatformRand) pattern(next byte) {
	r.next = next
	r.reads = 0
	r.bytes = 0
}

func (r *basicPlatformRand) failAfterBytes(n int) {
	r.fail = false
	r.failAfter = n
}

func (r *basicPlatformRand) recover() {
	r.fail = false
	r.failAfter = -1
}

func basicPlatformFrame(cc tpm2.TPMCC, params ...byte) []byte {
	out := make([]byte, 10+len(params))
	binary.BigEndian.PutUint16(out[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(out[2:6], uint32(len(out)))
	binary.BigEndian.PutUint32(out[6:10], uint32(cc))
	copy(out[10:], params)
	return out
}

func basicPlatformCall(t *testing.T, s *tpmsim.TPM, cc tpm2.TPMCC, params ...byte) (uint32, []byte) {
	t.Helper()
	out, err := s.Transport().Send(basicPlatformFrame(cc, params...))
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(out) < 10 {
		t.Fatalf("Send(0x%x) response has %d bytes: %x", uint32(cc), len(out), out)
	}
	if tag := binary.BigEndian.Uint16(out[0:2]); tag != uint16(tpm2.TPMSTNoSessions) {
		t.Fatalf("Send(0x%x) response tag 0x%x, want TPM_ST_NO_SESSIONS", uint32(cc), tag)
	}
	if size := int(binary.BigEndian.Uint32(out[2:6])); size != len(out) {
		t.Fatalf("Send(0x%x) response size %d, have %d bytes", uint32(cc), size, len(out))
	}
	return binary.BigEndian.Uint32(out[6:10]), append([]byte(nil), out[10:]...)
}

func openBasicProfile(t *testing.T, p tpmsim.Profile, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	s, err := tpmsim.NewBuilder().Profile(p).With(opts...).Open()
	if err != nil {
		t.Fatalf("Builder.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func openBasicPlatform(t *testing.T, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	return openBasicProfile(t, tpmsim.DefaultProfile().WithPlatformCommands(), opts...)
}

func TestPlatformBasicRequiresProfile(t *testing.T) {
	// WithPlatformCommands returns a copy: ignoring its result leaves the
	// receiver with the default profile.
	defaults := tpmsim.DefaultProfile()
	_ = defaults.WithPlatformCommands()
	off := openBasicProfile(t, defaults, tpmsim.WithSeed([]byte("platform-off")))
	commands := []struct {
		name   string
		cc     tpm2.TPMCC
		params []byte
	}{
		{"GetRandom", tpm2.TPMCCGetRandom, []byte{0, 1}},
		{"ReadClock", tpm2.TPMCCReadClock, nil},
		{"SelfTest", tpm2.TPMCCSelfTest, []byte{1}},
		{"GetTestResult", tpm2.TPMCCGetTestResult, nil},
	}
	for _, tc := range commands {
		rc, body := basicPlatformCall(t, off, tc.cc, tc.params...)
		if rc != uint32(tpm2.TPMRCCommandCode) || len(body) != 0 {
			t.Errorf("%s without profile: rc=0x%x body=%x, want TPM_RC_COMMAND_CODE", tc.name, rc, body)
		}
	}
	on := openBasicPlatform(t, tpmsim.WithSeed([]byte("platform-on")))
	if rc, body := basicPlatformCall(t, on, tpm2.TPMCCGetTestResult); rc != 0 || len(body) != 6 {
		t.Fatalf("GetTestResult with profile: rc=0x%x body=%x", rc, body)
	}
}

func TestPlatformBasicGetRandomWire(t *testing.T) {
	r := newBasicPlatformRand()
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("platform-random")), tpmsim.WithRand(r))

	for _, requested := range []int{0, 1, 32, 64, 100, 65535} {
		start := byte(requested)
		r.recover()
		r.pattern(start)
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCGetRandom, byte(requested>>8), byte(requested))
		wantLen := requested
		if wantLen > 64 {
			wantLen = 64
		}
		if rc != 0 {
			t.Fatalf("GetRandom(%d): rc=0x%x", requested, rc)
		}
		if len(body) != 2+wantLen {
			t.Fatalf("GetRandom(%d): body length %d, want %d", requested, len(body), 2+wantLen)
		}
		if got := int(binary.BigEndian.Uint16(body[:2])); got != wantLen {
			t.Fatalf("GetRandom(%d): TPM2B length %d, want %d", requested, got, wantLen)
		}
		want := make([]byte, wantLen)
		for i := range want {
			want[i] = start + byte(i)
		}
		if !bytes.Equal(body[2:], want) {
			t.Fatalf("GetRandom(%d): bytes %x, want %x", requested, body[2:], want)
		}
		if r.bytes != wantLen {
			t.Fatalf("GetRandom(%d): drew %d bytes, want %d", requested, r.bytes, wantLen)
		}
		if requested == 0 && r.reads != 0 {
			t.Fatalf("GetRandom(0): performed %d reads, want 0", r.reads)
		}
	}

	// Wrong parameter area sizes are rejected without drawing entropy.
	for _, params := range [][]byte{nil, {0x00}, {0x00, 0x01, 0x02}} {
		r.recover()
		r.pattern(0x40)
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCGetRandom, params...)
		want := uint32(tpm2.TPMRCSize)
		if len(params) < 2 {
			want = tpParam1(tpm2.TPMRCInsufficient)
		}
		if rc != want || len(body) != 0 {
			t.Errorf("GetRandom params %x: rc=0x%x body=%x, want 0x%x", params, rc, body, want)
		}
		if r.bytes != 0 {
			t.Errorf("GetRandom params %x: drew %d bytes on an invalid command", params, r.bytes)
		}
	}

	// An immediate entropy failure returns TPM_RC_FAILURE and no random bytes.
	r.recover()
	r.pattern(0x50)
	r.failAfterBytes(0)
	rc, body := basicPlatformCall(t, s, tpm2.TPMCCGetRandom, 0, 16)
	if rc != uint32(tpm2.TPMRCFailure) || len(body) != 0 {
		t.Fatalf("GetRandom entropy failure: rc=0x%x body=%x, want TPM_RC_FAILURE with no bytes", rc, body)
	}
	if r.bytes != 0 {
		t.Fatalf("GetRandom immediate failure drew %d bytes", r.bytes)
	}

	// A draw that fails after a partial read also returns no bytes, and a later
	// draw succeeds once the source recovers.
	r.recover()
	r.pattern(0x60)
	r.failAfterBytes(8)
	rc, body = basicPlatformCall(t, s, tpm2.TPMCCGetRandom, 0, 16)
	if rc != uint32(tpm2.TPMRCFailure) || len(body) != 0 {
		t.Fatalf("GetRandom partial failure: rc=0x%x body=%x, want TPM_RC_FAILURE with no bytes", rc, body)
	}
	if r.bytes != 8 {
		t.Fatalf("GetRandom partial failure drew %d bytes, want 8", r.bytes)
	}
	r.recover()
	r.pattern(0x70)
	rc, body = basicPlatformCall(t, s, tpm2.TPMCCGetRandom, 0, 4)
	if rc != 0 || len(body) != 6 || !bytes.Equal(body[2:], []byte{0x70, 0x71, 0x72, 0x73}) {
		t.Fatalf("GetRandom after recovery: rc=0x%x body=%x", rc, body)
	}
}

func TestPlatformBasicReadClockFixedClock(t *testing.T) {
	now := time.Date(2032, 3, 4, 5, 6, 7, 0, time.UTC)
	clock := func() time.Time { return now }
	s := openBasicPlatform(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("platform-clock")))

	read := func() (elapsed, clockVal uint64, reset, restart uint32, safe bool) {
		t.Helper()
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCReadClock)
		if rc != 0 {
			t.Fatalf("ReadClock: rc=0x%x", rc)
		}
		if len(body) != 25 {
			t.Fatalf("ReadClock: body length %d, want 25: %x", len(body), body)
		}
		return binary.BigEndian.Uint64(body[0:8]),
			binary.BigEndian.Uint64(body[8:16]),
			binary.BigEndian.Uint32(body[16:20]),
			binary.BigEndian.Uint32(body[20:24]),
			body[24] == 1
	}
	check := func(name string, wantElapsed, wantClock uint64, wantReset, wantRestart uint32, wantSafe bool) {
		t.Helper()
		elapsed, clockVal, reset, restart, safe := read()
		if elapsed != wantElapsed || clockVal != wantClock || reset != wantReset || restart != wantRestart || safe != wantSafe {
			t.Fatalf("%s: time=%d clock=%d reset=%d restart=%d safe=%v, want time=%d clock=%d reset=%d restart=%d safe=%v",
				name, elapsed, clockVal, reset, restart, safe,
				wantElapsed, wantClock, wantReset, wantRestart, wantSafe)
		}
	}

	check("fresh", 0, 0, 0, 0, true)

	now = now.Add(1500 * time.Millisecond)
	check("advance 1500ms", 1500, 1500, 0, 0, true)

	now = now.Add(-400 * time.Millisecond)
	check("backwards clock", 1500, 1500, 0, 0, true)
	now = now.Add(400 * time.Millisecond)
	check("return to high-water mark", 1500, 1500, 0, 0, true)
	now = now.Add(250 * time.Millisecond)
	check("advance 250ms", 1750, 1750, 0, 0, true)

	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	check("after Reset", 0, 1750, 1, 0, true)
	now = now.Add(100 * time.Millisecond)
	check("after Reset and 100ms", 100, 1850, 1, 0, true)

	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	check("after Restart", 0, 1850, 1, 1, true)

	// A clock rollback changes device.clock and clears safe, while the
	// power-on elapsed time stays monotonic.
	remove := s.Inject(tpmsim.Fault{
		Kind:  tpmsim.FaultClockRollback,
		Delay: 100 * time.Millisecond,
		Times: 1,
		Match: func(req tpmsim.Request) bool { return req.Command == tpm2.TPMCCReadClock },
	})
	check("after clock rollback", 0, 1750, 1, 1, false)
	remove()
	now = now.Add(50 * time.Millisecond)
	check("after rollback and 50ms", 50, 1800, 1, 1, false)

	for _, params := range [][]byte{{0x00}, {0x00, 0x00}} {
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCReadClock, params...)
		want := uint32(tpm2.TPMRCSize)
		if rc != want || len(body) != 0 {
			t.Errorf("ReadClock params %x: rc=0x%x body=%x, want 0x%x", params, rc, body, want)
		}
	}
}

func TestPlatformBasicSelfTestAndGetTestResult(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("platform-self-test")))

	for _, full := range []byte{0, 1} {
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCSelfTest, full)
		if rc != 0 || len(body) != 0 {
			t.Fatalf("SelfTest(%d): rc=0x%x body=%x, want success with no parameters", full, rc, body)
		}
	}
	wantValue := uint32(tpm2.TPMRCValue) | 0x40 | (1 << 8)
	for _, full := range []byte{2, 0xff} {
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCSelfTest, full)
		if rc != wantValue || len(body) != 0 {
			t.Errorf("SelfTest(%d): rc=0x%x body=%x, want TPM_RC_VALUE parameter 1 (0x%x)", full, rc, body, wantValue)
		}
	}
	for _, params := range [][]byte{nil, {0x01, 0x00}} {
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCSelfTest, params...)
		want := uint32(tpm2.TPMRCSize)
		if len(params) < 1 {
			want = tpParam1(tpm2.TPMRCInsufficient)
		}
		if rc != want || len(body) != 0 {
			t.Errorf("SelfTest params %x: rc=0x%x body=%x, want 0x%x", params, rc, body, want)
		}
	}

	rc, body := basicPlatformCall(t, s, tpm2.TPMCCGetTestResult)
	if rc != 0 {
		t.Fatalf("GetTestResult: rc=0x%x", rc)
	}
	if len(body) != 6 {
		t.Fatalf("GetTestResult: body length %d, want 6: %x", len(body), body)
	}
	if got := binary.BigEndian.Uint16(body[:2]); got != 0 {
		t.Fatalf("GetTestResult: outData size %d, want empty TPM2B_MAX_BUFFER", got)
	}
	if got := binary.BigEndian.Uint32(body[2:6]); got != 0 {
		t.Fatalf("GetTestResult: testResult 0x%x, want TPM_RC_SUCCESS", got)
	}
	for _, params := range [][]byte{{0x00}, {0x00, 0x00, 0x00, 0x00}} {
		rc, body := basicPlatformCall(t, s, tpm2.TPMCCGetTestResult, params...)
		want := uint32(tpm2.TPMRCSize)
		if rc != want || len(body) != 0 {
			t.Errorf("GetTestResult params %x: rc=0x%x body=%x, want 0x%x", params, rc, body, want)
		}
	}
}

func TestIncrementalSelfTest(t *testing.T) {
	s := openBasicPlatform(t)
	for _, tc := range []struct {
		in []byte
		rc uint32
	}{
		{[]byte{0, 0, 0, 0}, 0},
		{[]byte{0, 0, 0, 1, 0, 11}, 0},
		{[]byte{0, 0, 0, 1, 255, 255}, tpParam1(tpm2.TPMRCValue)},
		{[]byte{0, 0, 0, 1, 0}, tpParam1(tpm2.TPMRCInsufficient)},
		{[]byte{0, 0, 0, 65}, tpParam1(tpm2.TPMRCSize)},
		{[]byte{0, 0, 0, 0, 0}, uint32(tpm2.TPMRCSize)},
	} {
		code, body := basicPlatformCall(t, s, tpm2.TPMCCIncrementalSelfTest, tc.in...)
		if code != tc.rc || code == 0 && !bytes.Equal(body, make([]byte, 4)) || code != 0 && len(body) != 0 {
			t.Errorf("incremental test %x: got %#x %x, want %#x", tc.in, code, body, tc.rc)
		}
	}
}
