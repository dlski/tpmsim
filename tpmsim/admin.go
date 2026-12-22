package tpmsim

import (
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdStartup implements TPM2_Startup (Part 3 §9.3).
// Open already starts the TPM. Reject a second startup before changing reset counters.
func cmdStartup(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	mode := tpm2.TPMSU(c.p.U16())
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if s.startup.started {
		return nil, nil, wire.Errorf(tpm2.TPMRCInitialize, "tpmsim: already started")
	}
	kind := startReset
	if s.profile.platform {
		switch mode {
		case tpm2.TPMSUState:
			return nil, nil, s.resume()
		case tpm2.TPMSUClear:
			if s.life.shutdown == shutdownState {
				kind = startRestart
			}
		default:
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
	}
	if err := s.start(kind); err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: %v", err)
	}
	return nil, nil, nil
}

// cmdShutdown implements TPM2_Shutdown (Part 3 §9.4).
// Record the requested startup mode only after validating the complete parameter area.
func cmdShutdown(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	t := c.p.U16()
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	switch tpm2.TPMSU(t) {
	case tpm2.TPMSUClear:
		s.life.shutdown = shutdownClear
	case tpm2.TPMSUState:
		s.life.shutdown = shutdownState
	default:
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if s.profile.platform {
		s.startup.started = false
	}
	s.obs.traceShutdown(s.life.shutdown)
	return nil, nil, nil
}

// cmdDictionaryAttackLockReset implements TPM2_DictionaryAttackLockReset (Part 3 §25.2).
// Require the lockout hierarchy before clearing the failure count and timers.
func cmdDictionaryAttackLockReset(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if c.handles[0] != tpm2.TPMRHLockout {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	s.device.da.reset(s.device.daConfig.limits(), s.profile.platform)
	return nil, nil, nil
}
