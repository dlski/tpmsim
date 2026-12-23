package tpmsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// clockControlRand is a deterministic host entropy provider that can fail
// immediately or after a chosen number of bytes.
type clockControlRand struct {
	next      byte
	reads     int
	bytes     int
	fail      bool
	failAfter int
}

func newClockControlRand() *clockControlRand {
	return &clockControlRand{failAfter: -1}
}

func (r *clockControlRand) Read(p []byte) (int, error) {
	if r.fail || r.failAfter == 0 {
		r.fail = true
		return 0, errors.New("clock control entropy failure")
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

func (r *clockControlRand) pattern(next byte) {
	r.next = next
	r.reads = 0
	r.bytes = 0
	r.fail = false
	r.failAfter = -1
}

func (r *clockControlRand) failAfterBytes(n int) {
	r.fail = false
	r.failAfter = n
}

func (r *clockControlRand) recover() {
	r.fail = false
	r.failAfter = -1
}

func clockControlOpen(t *testing.T, opts ...Option) *TPM {
	t.Helper()
	all := append([]Option{WithSeed([]byte("clock-control"))}, opts...)
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0, all...)
	if err != nil {
		t.Fatalf("open platform profile: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func clockControlNoSessionFrame(cc tpm2.TPMCC, params ...byte) []byte {
	out := make([]byte, 10+len(params))
	binary.BigEndian.PutUint16(out[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(out[2:6], uint32(len(out)))
	binary.BigEndian.PutUint32(out[6:10], uint32(cc))
	copy(out[10:], params)
	return out
}

func clockControlAuthFrame(cc tpm2.TPMCC, handle tpm2.TPMHandle, params ...byte) []byte {
	out := make([]byte, 0, 10+4+4+9+len(params))
	out = binary.BigEndian.AppendUint16(out, uint16(tpm2.TPMSTSessions))
	out = binary.BigEndian.AppendUint32(out, 0) // size filled after appending
	out = binary.BigEndian.AppendUint32(out, uint32(cc))
	out = binary.BigEndian.AppendUint32(out, uint32(handle))
	out = binary.BigEndian.AppendUint32(out, 9) // one empty TPMT_SYM_DEF password session
	out = binary.BigEndian.AppendUint32(out, uint32(tpm2.TPMRSPW))
	out = binary.BigEndian.AppendUint16(out, 0) // nonce
	out = append(out, 0)                        // session attributes
	out = binary.BigEndian.AppendUint16(out, 0) // auth
	out = append(out, params...)
	binary.BigEndian.PutUint32(out[2:6], uint32(len(out)))
	return out
}

func clockControlCall(t *testing.T, s *TPM, frame []byte) (uint32, []byte) {
	t.Helper()
	resp, err := s.Transport().Send(frame)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	if len(resp) < 10 {
		t.Fatalf("response has %d bytes: %x", len(resp), resp)
	}
	rc := binary.BigEndian.Uint32(resp[6:10])
	if rc != 0 {
		if len(resp) != 10 {
			t.Fatalf("error response has %d bytes: %x", len(resp), resp)
		}
		return rc, nil
	}
	body := resp[10:]
	if tag := binary.BigEndian.Uint16(resp[0:2]); tag == uint16(tpm2.TPMSTSessions) {
		if len(body) < 4 {
			t.Fatalf("sessions response too short: %x", resp)
		}
		n := int(binary.BigEndian.Uint32(body[:4]))
		if n > len(body)-4 {
			t.Fatalf("response parameter size %d exceeds body: %x", n, resp)
		}
		body = body[4 : 4+n]
	}
	return 0, append([]byte(nil), body...)
}

func clockControlU64(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)
	return out
}

func clockControlB2(data []byte) []byte {
	out := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(out, uint16(len(data)))
	copy(out[2:], data)
	return out
}

func clockControlReadClock(t *testing.T, s *TPM) tpm2.TPMSTimeInfo {
	t.Helper()
	resp, err := (tpm2.ReadClock{}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("ReadClock: %v", err)
	}
	return resp.CurrentTime
}

func TestClockControlClockSetTransport(t *testing.T) {
	now := time.Date(2035, 4, 5, 6, 7, 8, 0, time.UTC)
	s := clockControlOpen(t,
		WithClock(func() time.Time { return now }),
		WithSeed([]byte("clock-control-set")),
	)
	wantValue := uint32(rcOf(wire.ParamError(tpm2.TPMRCValue, 1)))
	wantInsufficient := uint32(rcOf(wire.ParamError(tpm2.TPMRCInsufficient, 1)))
	wantHandle := uint32(rcOf(wire.HandleError(tpm2.TPMRCValue, 1)))

	check := func(name string, wantTime, wantClock uint64) {
		t.Helper()
		got := clockControlReadClock(t, s)
		if got.Time != wantTime || got.ClockInfo.Clock != wantClock {
			t.Fatalf("%s: time=%d clock=%d, want time=%d clock=%d",
				name, got.Time, got.ClockInfo.Clock, wantTime, wantClock)
		}
	}
	check("fresh typed ReadClock", 0, 0)

	set := func(name string, handle tpm2.TPMHandle, value uint64, wantRC uint32) {
		t.Helper()
		rc, body := clockControlCall(t, s,
			clockControlAuthFrame(tpm2.TPMCCClockSet, handle, clockControlU64(value)...))
		if rc != wantRC || len(body) != 0 {
			t.Fatalf("%s: rc=0x%x body=%x, want rc=0x%x with no parameters", name, rc, body, wantRC)
		}
	}

	set("platform set 5000", tpm2.TPMRHPlatform, 5000, 0)
	check("after ClockSet", 0, 5000)
	now = now.Add(250 * time.Millisecond)
	check("after 250ms", 250, 5250)
	set("owner set 6000", tpm2.TPMRHOwner, 6000, 0)
	check("after owner ClockSet", 250, 6000)
	set("equal value", tpm2.TPMRHPlatform, 6000, 0)
	set("below current", tpm2.TPMRHPlatform, 5999, wantValue)
	set("above maximum", tpm2.TPMRHPlatform, clockSetMaxTime+1, wantValue)
	set("wrong authority", tpm2.TPMRHEndorsement, 6000, wantHandle)
	check("after refused sets", 250, 6000)

	if rc, body := clockControlCall(t, s,
		clockControlNoSessionFrame(tpm2.TPMCCClockSet, clockControlU64(6000)...)); rc != uint32(tpm2.TPMRCAuthMissing) || len(body) != 0 {
		t.Fatalf("ClockSet without authorization: rc=0x%x body=%x, want TPM_RC_AUTH_MISSING", rc, body)
	}
	if rc, body := clockControlCall(t, s,
		clockControlAuthFrame(tpm2.TPMCCClockSet, tpm2.TPMRHPlatform, clockControlU64(6000)[:7]...)); rc != wantInsufficient || len(body) != 0 {
		t.Fatalf("ClockSet short parameter: rc=0x%x body=%x, want 0x%x", rc, body, wantInsufficient)
	}
	if rc, body := clockControlCall(t, s,
		clockControlAuthFrame(tpm2.TPMCCClockSet, tpm2.TPMRHPlatform, append(clockControlU64(6000), 0)...)); rc != uint32(tpm2.TPMRCSize) || len(body) != 0 {
		t.Fatalf("ClockSet trailing parameter: rc=0x%x body=%x, want TPM_RC_SIZE", rc, body)
	}
	check("after malformed frames", 250, 6000)

	set("architectural maximum", tpm2.TPMRHPlatform, clockSetMaxTime, 0)
	check("at maximum clock", 250, clockSetMaxTime)
}

func TestClockControlClockRateAdjustTransport(t *testing.T) {
	cases := []struct {
		name    string
		adjust  int8
		advance time.Duration
		want    uint64
	}{
		{"no change", 0, time.Second, 1000},
		{"coarse faster", 3, time.Second, 1010},
		{"medium faster", 2, time.Second, 1001},
		{"fine faster", 1, 100 * time.Second, 100003},
		{"coarse slower", -3, time.Second, 990},
		{"medium slower", -2, time.Second, 999},
		{"fine slower", -1, 100 * time.Second, 99996},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2036, 1, 2, 3, 4, 5, 0, time.UTC)
			s := clockControlOpen(t,
				WithClock(func() time.Time { return now }),
				WithSeed([]byte("clock-control-rate-"+tc.name)),
			)
			rc, body := clockControlCall(t, s,
				clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHPlatform, byte(tc.adjust)))
			if rc != 0 || len(body) != 0 {
				t.Fatalf("ClockRateAdjust(%d): rc=0x%x body=%x", tc.adjust, rc, body)
			}
			now = now.Add(tc.advance)
			got := clockControlReadClock(t, s)
			if got.Time != tc.want || got.ClockInfo.Clock != tc.want {
				t.Fatalf("after %v: time=%d clock=%d, want %d/%d",
					tc.advance, got.Time, got.ClockInfo.Clock, tc.want, tc.want)
			}
		})
	}
}

func TestClockControlClockRateAdjustCarryAndBounds(t *testing.T) {
	t.Run("carry across commands", func(t *testing.T) {
		now := time.Date(2037, 1, 1, 0, 0, 0, 0, time.UTC)
		s := clockControlOpen(t,
			WithClock(func() time.Time { return now }),
			WithSeed([]byte("clock-control-carry")),
		)
		// Owner is also a provisioning hierarchy for ClockRateAdjust.
		if rc, body := clockControlCall(t, s,
			clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHOwner, 0xff)); rc != 0 || len(body) != 0 {
			t.Fatalf("ClockRateAdjust(owner fine slower): rc=0x%x body=%x", rc, body)
		}
		for range 1000 {
			now = now.Add(time.Millisecond)
			got := clockControlReadClock(t, s)
			if got.Time != got.ClockInfo.Clock {
				t.Fatalf("time %d and clock %d diverged", got.Time, got.ClockInfo.Clock)
			}
		}
		got := clockControlReadClock(t, s)
		if got.Time != 999 || got.ClockInfo.Clock != 999 {
			t.Fatalf("1000ms fine slower: time=%d clock=%d, want 999/999 (carry retained)",
				got.Time, got.ClockInfo.Clock)
		}
	})

	for _, tc := range []struct {
		name   string
		adjust int8
		want   uint64
	}{
		{"upper clamp", 3, 1166},
		{"lower clamp", -3, 833},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2037, 1, 1, 0, 0, 0, 0, time.UTC)
			s := clockControlOpen(t,
				WithClock(func() time.Time { return now }),
				WithSeed([]byte("clock-control-bounds-"+tc.name)),
			)
			for range 100 {
				if rc, body := clockControlCall(t, s,
					clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHPlatform, byte(tc.adjust))); rc != 0 || len(body) != 0 {
					t.Fatalf("ClockRateAdjust(%d): rc=0x%x body=%x", tc.adjust, rc, body)
				}
			}
			now = now.Add(time.Second)
			got := clockControlReadClock(t, s)
			if got.Time != tc.want || got.ClockInfo.Clock != tc.want {
				t.Fatalf("clamped rate after 1s: time=%d clock=%d, want %d/%d",
					got.Time, got.ClockInfo.Clock, tc.want, tc.want)
			}
		})
	}
}

func TestClockControlClockRateAdjustErrors(t *testing.T) {
	now := time.Date(2038, 1, 1, 0, 0, 0, 0, time.UTC)
	s := clockControlOpen(t,
		WithClock(func() time.Time { return now }),
		WithSeed([]byte("clock-control-rate-errors")),
	)
	wantValue := uint32(rcOf(wire.ParamError(tpm2.TPMRCValue, 1)))
	wantInsufficient := uint32(rcOf(wire.ParamError(tpm2.TPMRCInsufficient, 1)))
	wantHandle := uint32(rcOf(wire.HandleError(tpm2.TPMRCValue, 1)))

	for _, adjust := range []byte{0x04, 0xfc, 0x7f, 0x80} {
		rc, body := clockControlCall(t, s,
			clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHPlatform, adjust))
		if rc != wantValue || len(body) != 0 {
			t.Errorf("invalid adjust 0x%02x: rc=0x%x body=%x, want 0x%x", adjust, rc, body, wantValue)
		}
	}
	if rc, body := clockControlCall(t, s,
		clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHPlatform)); rc != wantInsufficient || len(body) != 0 {
		t.Errorf("short ClockRateAdjust: rc=0x%x body=%x, want 0x%x", rc, body, wantInsufficient)
	}
	if rc, body := clockControlCall(t, s,
		clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHPlatform, 0, 0)); rc != uint32(tpm2.TPMRCSize) || len(body) != 0 {
		t.Errorf("trailing ClockRateAdjust: rc=0x%x body=%x, want TPM_RC_SIZE", rc, body)
	}
	if rc, body := clockControlCall(t, s,
		clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHEndorsement, 0)); rc != wantHandle || len(body) != 0 {
		t.Errorf("wrong ClockRateAdjust authority: rc=0x%x body=%x, want 0x%x", rc, body, wantHandle)
	}
	if rc, body := clockControlCall(t, s,
		clockControlNoSessionFrame(tpm2.TPMCCClockRateAdjust, 0x40, 0, 0, 1, 0)); rc != uint32(tpm2.TPMRCAuthMissing) || len(body) != 0 {
		t.Errorf("ClockRateAdjust without authorization: rc=0x%x body=%x, want TPM_RC_AUTH_MISSING", rc, body)
	}

	if rc, body := clockControlCall(t, s,
		clockControlAuthFrame(tpm2.TPMCCClockRateAdjust, tpm2.TPMRHPlatform, 0)); rc != 0 || len(body) != 0 {
		t.Fatalf("ClockRateAdjust(no change): rc=0x%x body=%x", rc, body)
	}
	now = now.Add(time.Second)
	got := clockControlReadClock(t, s)
	if got.Time != 1000 || got.ClockInfo.Clock != 1000 {
		t.Fatalf("invalid adjustments changed rate: time=%d clock=%d, want 1000/1000",
			got.Time, got.ClockInfo.Clock)
	}
}

func TestClockControlAdjustElapsedOverflow(t *testing.T) {
	max := ^uint64(0)

	faster := lifecycleState{ratePPM: clockRateLimitPPM}
	if got := faster.adjustElapsed(max); got != max {
		t.Fatalf("adjustElapsed(max) at upper rate = %d, want saturation at %d", got, max)
	}
	if faster.rateCarry < 0 || faster.rateCarry >= clockRateScalePPM {
		t.Fatalf("rateCarry %d after saturation is outside [0,%d)", faster.rateCarry, clockRateScalePPM)
	}

	slower := lifecycleState{ratePPM: -clockRateLimitPPM}
	if got := slower.adjustElapsed(max); got == 0 || got == max {
		t.Fatalf("adjustElapsed(max) at lower rate = %d, want a finite reduced value", got)
	}

	fine := lifecycleState{ratePPM: -clockRateFineStepPPM}
	var total uint64
	for range 1000 {
		total += fine.adjustElapsed(1)
	}
	if total != 999 {
		t.Fatalf("1000 x 1ms at fine slower = %d, want 999", total)
	}
	if got := fine.adjustElapsed(0); got != 0 {
		t.Fatalf("adjustElapsed(0) = %d, want 0", got)
	}

	rate := lifecycleState{}
	rate.adjustRate(clockRateCoarseStepPPM)
	if rate.ratePPM != clockRateCoarseStepPPM {
		t.Fatalf("adjustRate = %d, want %d", rate.ratePPM, clockRateCoarseStepPPM)
	}
	for range 20 {
		rate.adjustRate(-clockRateCoarseStepPPM)
	}
	if rate.ratePPM != -clockRateLimitPPM {
		t.Fatalf("adjustRate clamp = %d, want %d", rate.ratePPM, -clockRateLimitPPM)
	}
}

func TestClockControlStirRandomTransport(t *testing.T) {
	r := newClockControlRand()
	s := clockControlOpen(t, WithRand(r), WithSeed([]byte("clock-control-stir")))

	for _, n := range []int{0, 1, 32, 128} {
		r.pattern(byte(0x10 + n))
		data := bytes.Repeat([]byte{byte(0xa0 + n)}, n)
		rc, body := clockControlCall(t, s,
			clockControlNoSessionFrame(tpm2.TPMCCStirRandom, clockControlB2(data)...))
		if rc != 0 || len(body) != 0 {
			t.Fatalf("StirRandom(%d bytes): rc=0x%x body=%x", n, rc, body)
		}
		if r.bytes != stirRandomHostEntropyBytes {
			t.Fatalf("StirRandom(%d bytes) drew %d host bytes, want %d",
				n, r.bytes, stirRandomHostEntropyBytes)
		}
	}

	wantSize := uint32(rcOf(wire.ParamError(tpm2.TPMRCSize, 1)))
	wantInsufficient := uint32(rcOf(wire.ParamError(tpm2.TPMRCInsufficient, 1)))
	invalid := []struct {
		name   string
		params []byte
		want   uint32
	}{
		{"oversized", clockControlB2(make([]byte, stirRandomMaxData+1)), wantSize},
		{"missing size", nil, wantInsufficient},
		{"partial size", []byte{0}, wantInsufficient},
		{"truncated data", []byte{0, 4, 1, 2}, wantInsufficient},
		{"trailing byte", append(clockControlB2([]byte{1, 2, 3}), 0), uint32(tpm2.TPMRCSize)},
	}
	for _, tc := range invalid {
		r.pattern(0x20)
		rc, body := clockControlCall(t, s,
			clockControlNoSessionFrame(tpm2.TPMCCStirRandom, tc.params...))
		if rc != tc.want || len(body) != 0 {
			t.Errorf("%s: rc=0x%x body=%x, want 0x%x", tc.name, rc, body, tc.want)
		}
		if r.bytes != 0 {
			t.Errorf("%s drew %d host bytes on invalid input", tc.name, r.bytes)
		}
	}

	// Caller data is not sole entropy: a failing host provider fails the
	// command even when inData is non-empty.
	r.pattern(0x30)
	r.failAfterBytes(0)
	caller := clockControlB2([]byte("caller-only-entropy"))
	if rc, body := clockControlCall(t, s,
		clockControlNoSessionFrame(tpm2.TPMCCStirRandom, caller...)); rc != uint32(tpm2.TPMRCFailure) || len(body) != 0 {
		t.Fatalf("StirRandom host failure: rc=0x%x body=%x, want TPM_RC_FAILURE", rc, body)
	}
	if r.bytes != 0 {
		t.Fatalf("StirRandom host failure drew %d bytes, want 0", r.bytes)
	}
	r.pattern(0x40)
	r.failAfterBytes(8)
	if rc, body := clockControlCall(t, s,
		clockControlNoSessionFrame(tpm2.TPMCCStirRandom, caller...)); rc != uint32(tpm2.TPMRCFailure) || len(body) != 0 {
		t.Fatalf("StirRandom partial host failure: rc=0x%x body=%x, want TPM_RC_FAILURE", rc, body)
	}
	if r.bytes != 8 {
		t.Fatalf("StirRandom partial host failure drew %d bytes, want 8", r.bytes)
	}
	r.recover()
	r.pattern(0x50)
	if rc, body := clockControlCall(t, s,
		clockControlNoSessionFrame(tpm2.TPMCCStirRandom, clockControlB2(nil)...)); rc != 0 || len(body) != 0 {
		t.Fatalf("StirRandom after host recovery: rc=0x%x body=%x", rc, body)
	}

	// The caller's bytes are not returned as random output; GetRandom keeps
	// drawing from the configured host provider.
	r.pattern(0x60)
	if rc, body := clockControlCall(t, s,
		clockControlNoSessionFrame(tpm2.TPMCCStirRandom, clockControlB2([]byte("call"))...)); rc != 0 || len(body) != 0 {
		t.Fatalf("StirRandom before GetRandom: rc=0x%x body=%x", rc, body)
	}
	drawn := r.bytes
	rng, err := (tpm2.GetRandom{BytesRequested: 4}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("GetRandom after StirRandom: %v", err)
	}
	if len(rng.RandomBytes.Buffer) != 4 || bytes.Equal(rng.RandomBytes.Buffer, []byte("call")) {
		t.Fatalf("GetRandom returned %x, want 4 host-provider bytes", rng.RandomBytes.Buffer)
	}
	if r.bytes != drawn+4 {
		t.Fatalf("GetRandom after StirRandom drew %d host bytes, want %d", r.bytes-drawn, 4)
	}
}

func TestClockControlHostRollbackAndFaultOrder(t *testing.T) {
	now := time.Date(2039, 1, 1, 0, 0, 0, 0, time.UTC)
	s := clockControlOpen(t,
		WithClock(func() time.Time { return now }),
		WithSeed([]byte("clock-control-rollback")),
	)
	start := now
	if got := clockControlReadClock(t, s); got.Time != 0 || got.ClockInfo.Clock != 0 {
		t.Fatalf("fresh clock: time=%d clock=%d", got.Time, got.ClockInfo.Clock)
	}
	now = start.Add(2 * time.Second)
	if got := clockControlReadClock(t, s); got.Time != 2000 || got.ClockInfo.Clock != 2000 {
		t.Fatalf("after 2s: time=%d clock=%d", got.Time, got.ClockInfo.Clock)
	}
	// A backwards host clock leaves the high-water mark in place.
	now = start.Add(time.Second)
	if got := clockControlReadClock(t, s); got.Time != 2000 || got.ClockInfo.Clock != 2000 {
		t.Fatalf("after host rollback: time=%d clock=%d", got.Time, got.ClockInfo.Clock)
	}
	now = start.Add(2500 * time.Millisecond)
	if got := clockControlReadClock(t, s); got.Time != 2500 || got.ClockInfo.Clock != 2500 {
		t.Fatalf("after 500ms past mark: time=%d clock=%d", got.Time, got.ClockInfo.Clock)
	}

	remove := s.Inject(Fault{
		Kind:  FaultClockRollback,
		Delay: 500 * time.Millisecond,
		Times: 1,
		Match: func(req Request) bool { return req.Command == tpm2.TPMCCGetRandom },
	})
	defer remove()
	now = start.Add(3500 * time.Millisecond)
	if _, err := (tpm2.GetRandom{BytesRequested: 1}).Execute(s.Transport()); err != nil {
		t.Fatalf("GetRandom with rollback fault: %v", err)
	}
	got := clockControlReadClock(t, s)
	if got.Time != 3500 || got.ClockInfo.Clock != 3000 {
		t.Fatalf("fault after host sample: time=%d clock=%d, want 3500/3000", got.Time, got.ClockInfo.Clock)
	}
}
