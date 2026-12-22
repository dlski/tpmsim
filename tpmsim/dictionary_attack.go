package tpmsim

import "math"

// DA timing, in milliseconds, as TPM_PT_LOCKOUT_INTERVAL and
// TPM_PT_LOCKOUT_RECOVERY report them in seconds.
const (
	maxAuthFail       = 3
	lockoutIntervalMS = 1000 * 1000
	lockoutRecoveryMS = 1000 * 1000
)

// failProtected records one failed authorization for a DA-protected entity.
// The platform profile recomputes lockout; enrollment retains its original
// fixed countdown. A zero interval disables the failure count.
func (da *daState) failProtected(limits daLimits, platform bool) {
	if limits.intervalMS == 0 {
		return
	}
	da.FailureCount++
	da.LockoutCounter = limits.intervalMS
	if platform {
		da.updateLockout(limits)
	} else if da.FailureCount >= limits.tries {
		// Enrollment retains its original fixed countdown.
		da.InLockout = true
		da.LockoutTimer = limits.recoveryMS
		da.FailureCount = 0
	}
}

// failRecovery records one failed lockoutAuth authorization. Only that
// credential uses lockoutRecovery; failedTries is unaffected.
func (da *daState) failRecovery(limits daLimits) {
	da.RecoveryDisabled = true
	da.RecoveryRemaining = limits.recoveryMS
}

// advance applies elapsed milliseconds once to recovery and ordinary DA
// timers. The caller samples the clock.
func (da *daState) advance(elapsedMS uint64, limits daLimits, platform bool) {
	if da.RecoveryRemaining > 0 {
		if elapsedMS >= da.RecoveryRemaining {
			da.RecoveryRemaining = 0
			da.RecoveryDisabled = false
		} else {
			da.RecoveryRemaining -= elapsedMS
		}
	}
	if platform {
		da.recoverFailures(limits, elapsedMS)
		da.updateLockout(limits)
		return
	}
	// Enrollment exposes the remaining interval in its capability response.
	da.LockoutCounter -= min(elapsedMS, da.LockoutCounter)
	if da.LockoutTimer > 0 {
		da.LockoutTimer -= min(elapsedMS, da.LockoutTimer)
		if da.LockoutTimer == 0 {
			da.InLockout = false
		}
	}
}

// applyLimits rebases the elapsed portion of the current failure interval onto
// the new limits and recomputes lockout. The caller stores the new configuration.
func (da *daState) applyLimits(old, next daLimits) {
	elapsed := old.intervalMS - min(old.intervalMS, da.LockoutCounter)
	da.LockoutCounter = next.intervalMS
	da.recoverFailures(next, elapsed)
	da.updateLockout(next)
}

// reset clears the failure count and timers. The platform profile recomputes
// lockout so an explicit zero threshold remains locked; enrollment leaves the
// zero state.
func (da *daState) reset(limits daLimits, platform bool) {
	*da = daState{}
	if platform {
		da.updateLockout(limits)
	}
}

// clearZeroRecovery clears a recovery disablement that cannot expire when
// lockoutRecovery is zero.
func (da *daState) clearZeroRecovery(limits daLimits) {
	if limits.recoveryMS == 0 {
		da.RecoveryDisabled = false
		da.RecoveryRemaining = 0
	}
}

// restoreLegacyLockout repairs an image that entered lockout by zeroing
// failedTries, preserving lockout and the remaining interval, then recomputes
// the timers from the configured limits.
func (da *daState) restoreLegacyLockout(limits daLimits) {
	if da.InLockout && da.FailureCount == 0 && limits.tries > 0 {
		da.FailureCount = limits.tries
		if da.LockoutCounter == 0 {
			da.LockoutCounter = limits.intervalMS
		}
	}
	da.updateLockout(limits)
}

// Part 1 §16.8.2. Each complete recoveryTime interval retires one failure.
// LockoutCounter is the time left until the next decrement in a host image.
func (da *daState) recoverFailures(limits daLimits, elapsed uint64) {
	interval := limits.intervalMS
	if interval == 0 || da.FailureCount == 0 {
		da.FailureCount, da.LockoutCounter = 0, 0
		return
	}
	if elapsed < da.LockoutCounter {
		da.LockoutCounter -= elapsed
		return
	}
	elapsed -= da.LockoutCounter
	if elapsed/interval >= uint64(da.FailureCount-1) {
		da.FailureCount, da.LockoutCounter = 0, 0
		return
	}
	da.FailureCount -= 1 + int(elapsed/interval)
	da.LockoutCounter = interval - elapsed%interval
}

// Part 1 §§16.8.3–4. Ordinary lockout follows failedTries. Only a failed
// lockoutAuth uses lockoutRecovery. A zero threshold disables protected use
// even after DictionaryAttackLockReset clears the failure count.
func (da *daState) updateLockout(limits daLimits) {
	tries, interval := limits.tries, limits.intervalMS
	da.InLockout = da.FailureCount >= tries
	da.LockoutTimer = 0
	if da.InLockout && tries > 0 {
		// Lowering maxTries may require more than one decrement to recover.
		extra := uint64(da.FailureCount - tries)
		if interval > 0 && extra > (math.MaxUint64-da.LockoutCounter)/interval {
			da.LockoutTimer = math.MaxUint64
			return
		}
		da.LockoutTimer = da.LockoutCounter + extra*interval
	}
}
