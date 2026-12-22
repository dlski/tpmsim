package tpmsim

import (
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// daParameters is the persistent dictionary-attack configuration written by
// TPM2_DictionaryAttackParameters. The zero value keeps the simulator's
// defaults; Set distinguishes an all-zero explicit configuration from that
// zero value, because recoveryTime and lockoutRecovery may legitimately be 0.
type daParameters struct {
	MaxTries        uint32 // newMaxTries
	RecoveryTime    uint32 // seconds; TPM_PT_LOCKOUT_INTERVAL
	LockoutRecovery uint32 // seconds; TPM_PT_LOCKOUT_RECOVERY
	Set             bool
}

// daLimits is the resolved DA configuration in the units used by daState:
// failures before lockout and millisecond timers.
type daLimits struct {
	tries      int
	intervalMS uint64
	recoveryMS uint64
}

// limits resolves the active DA limits. The zero value selects the simulator
// defaults; Set distinguishes an explicit all-zero configuration.
func (p daParameters) limits() daLimits {
	if !p.Set {
		return daLimits{tries: maxAuthFail, intervalMS: lockoutIntervalMS, recoveryMS: lockoutRecoveryMS}
	}
	return daLimits{
		tries:      int(p.MaxTries),
		intervalMS: uint64(p.RecoveryTime) * 1000,
		recoveryMS: uint64(p.LockoutRecovery) * 1000,
	}
}

// cmdDictionaryAttackParameters implements TPM2_DictionaryAttackParameters (Part 3 §25.3).
// Only lockoutAuth may change the persistent DA limits, and the
// three UINT32 parameters are all accepted values, including explicit zeroes.
func cmdDictionaryAttackParameters(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.handles[0] != tpm2.TPMRHLockout {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	if err := platformExactParams(c, 12); err != nil {
		return nil, nil, err
	}
	next := daParameters{
		MaxTries:        c.p.U32(),
		RecoveryTime:    c.p.U32(),
		LockoutRecovery: c.p.U32(),
		Set:             true,
	}
	s.device.applyDictionaryAttackParameters(next)
	return nil, nil, nil
}

// Changing the threshold keeps failedTries. Reapply the elapsed portion
// of the current recovery interval so a shorter interval takes effect now.
func (d *persistentState) applyDictionaryAttackParameters(next daParameters) {
	old := d.daConfig.limits()
	d.daConfig = next
	d.da.applyLimits(old, next.limits())
}
