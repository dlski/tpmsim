package tpmsim

import "testing"

// TestDAStateExplicitLimits exercises the DA owner without constructing a TPM.
// Limits and profile behavior are explicit inputs; elapsed time is passed in.
func TestDAStateExplicitLimits(t *testing.T) {
	limits := daLimits{tries: 2, intervalMS: 5000, recoveryMS: 7000}
	var da daState
	da.failProtected(limits, true)
	if da.FailureCount != 1 || da.LockoutCounter != 5000 || da.InLockout {
		t.Fatalf("first platform failure: %+v", da)
	}
	da.advance(2000, limits, true)
	if da.FailureCount != 1 || da.LockoutCounter != 3000 || da.InLockout {
		t.Fatalf("partial elapsed interval: %+v", da)
	}
	da.failProtected(limits, true)
	if da.FailureCount != 2 || da.LockoutCounter != 5000 || !da.InLockout || da.LockoutTimer != 5000 {
		t.Fatalf("second platform failure: %+v", da)
	}
	da.advance(5000, limits, true)
	if da.FailureCount != 1 || da.LockoutCounter != 5000 || da.InLockout || da.LockoutTimer != 0 {
		t.Fatalf("elapsed interval recovery: %+v", da)
	}

	// A zero interval leaves the failure count untouched.
	zeroLimits := daLimits{tries: 0, intervalMS: 0, recoveryMS: 0}
	var zero daState
	zero.failProtected(zeroLimits, true)
	if zero != (daState{}) {
		t.Fatalf("zero interval failure: %+v", zero)
	}

	// Recovery disablement is independent and expires once.
	var recovery daState
	recovery.failRecovery(limits)
	if !recovery.RecoveryDisabled || recovery.RecoveryRemaining != 7000 {
		t.Fatalf("recovery failure: %+v", recovery)
	}
	recovery.advance(3000, limits, true)
	if !recovery.RecoveryDisabled || recovery.RecoveryRemaining != 4000 {
		t.Fatalf("partial recovery: %+v", recovery)
	}
	recovery.advance(4000, limits, true)
	if recovery.RecoveryDisabled || recovery.RecoveryRemaining != 0 {
		t.Fatalf("completed recovery: %+v", recovery)
	}

	// Reconfiguring limits rebases elapsed time onto the new interval.
	old := daLimits{tries: 5, intervalMS: 10000, recoveryMS: 10000}
	next := daLimits{tries: 5, intervalMS: 5000, recoveryMS: 10000}
	var rebased daState
	rebased.failProtected(old, true)
	rebased.advance(3000, old, true)
	rebased.applyLimits(old, next)
	if rebased.FailureCount != 1 || rebased.LockoutCounter != 2000 || rebased.InLockout {
		t.Fatalf("rebased interval: %+v", rebased)
	}

	// Enrollment keeps its fixed lockout countdown; platform recomputes reset.
	enrollment := daLimits{tries: 2, intervalMS: 1000, recoveryMS: 4000}
	var enrolled daState
	enrolled.failProtected(enrollment, false)
	enrolled.failProtected(enrollment, false)
	if !enrolled.InLockout || enrolled.FailureCount != 0 || enrolled.LockoutTimer != 4000 {
		t.Fatalf("enrollment lockout: %+v", enrolled)
	}
	enrolled.advance(1000, enrollment, false)
	if !enrolled.InLockout || enrolled.LockoutTimer != 3000 {
		t.Fatalf("enrollment countdown: %+v", enrolled)
	}
	enrolled.advance(3000, enrollment, false)
	if enrolled.InLockout || enrolled.LockoutTimer != 0 {
		t.Fatalf("enrollment recovery: %+v", enrolled)
	}
	var reset daState
	reset.FailureCount, reset.InLockout = 3, true
	reset.reset(zeroLimits, true)
	if !reset.InLockout || reset.FailureCount != 0 || reset.LockoutTimer != 0 {
		t.Fatalf("platform zero threshold reset: %+v", reset)
	}
	reset.reset(zeroLimits, false)
	if reset != (daState{}) {
		t.Fatalf("enrollment reset: %+v", reset)
	}
}
