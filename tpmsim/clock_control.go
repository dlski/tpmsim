package tpmsim

import (
	"encoding/binary"
	"io"

	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// Clock-rate control constants. The three adjustment steps mirror the reference
// platform's 1%, 0.1% and minimum (~1/30000) rate changes expressed in parts per
// million, with the reference guard band bounding the accumulated adjustment.
const (
	clockRateScalePPM      int64  = 1_000_000
	clockRateFineStepPPM   int64  = 33
	clockRateMediumStepPPM int64  = 1_000
	clockRateCoarseStepPPM int64  = 10_000
	clockRateLimitPPM      int64  = 166_666
	clockSetMaxTime        uint64 = 0xFFFF000000000000
)

const (
	// stirRandomMaxData is the reference TPM2B_SENSITIVE_DATA capacity.
	stirRandomMaxData = 128
	// stirRandomHostEntropyBytes matches the reference DRBG seed size: 32-byte
	// AES key plus a 16-byte IV. It is drawn from the configured host provider.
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

// clockControlProvisioningAuthority accepts the two provisioning handles named
// by TPMI_RH_PROVISION; a handle type mismatch is TPM_RC_VALUE on handle 1.
func clockControlProvisioningAuthority(h tpm2.TPMHandle) error {
	if h != tpm2.TPMRHOwner && h != tpm2.TPMRHPlatform {
		return wire.HandleError(tpm2.TPMRCValue, 1)
	}
	return nil
}

// cmdClockSet implements TPM2_ClockSet (Part 3 §29.2).
// Check the provisioning authority, validate the complete UINT64 parameter,
// reject values above the architectural limit or below the current clock, then
// move the persistent device clock without changing power-on elapsed time.
func cmdClockSet(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := clockControlProvisioningAuthority(c.handles[0]); err != nil {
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
// Check the provisioning authority and the signed one-byte TPM_CLOCK_ADJUST
// value before applying a bounded additive change to the clock rate.
func cmdClockRateAdjust(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := clockControlProvisioningAuthority(c.handles[0]); err != nil {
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
// Validate the TPM2B_SENSITIVE_DATA parameter and its exact extent before
// touching entropy. Then obtain fresh host entropy on every call, including an
// empty inData, so caller bytes are only additional input and never the sole
// entropy source.
//
// Provider semantics: Options.Rand is the host seed entropy provider (default
// crypto/rand.Reader, injectable with WithRand). GetRandom draws directly from
// that provider, so the simulator has no separate retained DRBG state to carry
// a stir; StirRandom requires a successful host draw and cannot fabricate a
// result from caller data alone.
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
