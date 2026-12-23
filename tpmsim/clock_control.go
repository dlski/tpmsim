package tpmsim

import (
	"encoding/binary"
	"io"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// Rate steps and the cumulative limit are expressed in parts per million.
const (
	clockRateScalePPM      int64  = 1_000_000
	clockRateFineStepPPM   int64  = 33
	clockRateMediumStepPPM int64  = 1_000
	clockRateCoarseStepPPM int64  = 10_000
	clockRateLimitPPM      int64  = 166_666
	clockSetMaxTime        uint64 = 0xFFFF000000000000
)

const (
	// TPM2B_SENSITIVE_DATA capacity for StirRandom.
	stirRandomMaxData = 128
	// Model one seed-sized entropy draw (32-byte key plus 16-byte IV).
	stirRandomHostEntropyBytes = 48
)

// addClockRatePPM applies one bounded additive rate step without overflowing.
func addClockRatePPM(cur, delta int64) int64 {
	if cur > clockRateLimitPPM {
		cur = clockRateLimitPPM
	}
	if cur < -clockRateLimitPPM {
		cur = -clockRateLimitPPM
	}
	if delta > 0 && cur > clockRateLimitPPM-delta {
		return clockRateLimitPPM
	}
	if delta < 0 && cur < -clockRateLimitPPM-delta {
		return -clockRateLimitPPM
	}
	return cur + delta
}

// adjustElapsed converts a host elapsed-millisecond interval into TPM
// milliseconds under the lifecycle's current rate adjustment. The fractional
// millisecond remainder is retained in rateCarry so repeated commands do not
// lose or gain time. The result is monotonic, bounded below by zero, and
// saturates rather than wrapping on uint64 overflow.
func (l *lifecycleState) adjustElapsed(ms uint64) uint64 {
	if ms == 0 {
		return 0
	}
	base := uint64(clockRateScalePPM)
	rate := l.ratePPM
	if rate > clockRateLimitPPM {
		rate = clockRateLimitPPM
	}
	if rate < -clockRateLimitPPM {
		rate = -clockRateLimitPPM
	}
	factor := uint64(clockRateScalePPM + rate)
	if factor == 0 {
		return 0
	}
	// Keep the carry in the canonical nonnegative remainder range.
	carry := l.rateCarry % clockRateScalePPM
	if carry < 0 {
		carry += clockRateScalePPM
	}
	// Split ms so ms*factor cannot overflow before the saturation check.
	q := ms / base
	r := ms % base
	frac := r*factor + uint64(carry)
	extra := frac / base
	l.rateCarry = int64(frac % base)
	max := ^uint64(0)
	if q > (max-extra)/factor {
		return max
	}
	return q*factor + extra
}

// adjustRate applies one bounded additive clock-rate step to the lifecycle.
func (l *lifecycleState) adjustRate(delta int64) {
	l.ratePPM = addClockRatePPM(l.ratePPM, delta)
}

// cmdClockSet implements TPM2_ClockSet (Part 3 §29.2).
// Advancing Clock leaves elapsed time since power-on unchanged.
func cmdClockSet(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := checkProvisioningHandle(c.handles[0]); err != nil {
		return nil, nil, err
	}
	if err := platformExactParams(c, 8); err != nil {
		return nil, nil, err
	}
	newTime := binary.BigEndian.Uint64(c.p.Take(8))
	if newTime > clockSetMaxTime || newTime < s.device.clockMS {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	s.device.clockMS = newTime
	return nil, nil, nil
}

// cmdClockRateAdjust implements TPM2_ClockRateAdjust (Part 3 §29.3).
// Adjustments accumulate up to the profile limit.
func cmdClockRateAdjust(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := checkProvisioningHandle(c.handles[0]); err != nil {
		return nil, nil, err
	}
	if err := platformExactParams(c, 1); err != nil {
		return nil, nil, err
	}
	var delta int64
	switch int8(c.p.U8()) {
	case -3:
		delta = -clockRateCoarseStepPPM
	case -2:
		delta = -clockRateMediumStepPPM
	case -1:
		delta = -clockRateFineStepPPM
	case 0:
		delta = 0
	case 1:
		delta = clockRateFineStepPPM
	case 2:
		delta = clockRateMediumStepPPM
	case 3:
		delta = clockRateCoarseStepPPM
	default:
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	s.life.adjustRate(delta)
	return nil, nil, nil
}

// cmdStirRandom implements TPM2_StirRandom (Part 3 §16.2).
// Require a fresh host entropy draw even for empty input. This simulator keeps
// no separate generator state to carry a stir across calls.
func cmdStirRandom(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.p.Remaining() < 2 {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	n := int(c.p.U16())
	if n > stirRandomMaxData {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if c.p.Remaining() < n {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	_ = c.p.Take(n) // caller additional input; never a substitute for host entropy
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	hostSeed := make([]byte, stirRandomHostEntropyBytes)
	if _, err := io.ReadFull(s.cfg.rand, hostSeed); err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: stirring randomness: %v", err)
	}
	clear(hostSeed)
	return nil, nil, nil
}
