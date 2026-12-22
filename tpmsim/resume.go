package tpmsim

import (
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// resumeSavedPCRs is the number of PCRs whose values the MS reference saves on
// Shutdown(STATE) and restores on Startup(STATE). PCRs 0..15 are state-saved;
// PCRs 16..23 are rebuilt at the startup locality.
const resumeSavedPCRs = 16

// resumePCRExtendCounter reports whether rebuilding a non-saved PCR at startup
// increments the PCR update counter. The reference's PCRChanged skips the TCB
// group PCR 20..22; PCRs 16, 17, 18, 19 and 23 increment it.
func resumePCRExtendCounter(pcr int) bool {
	return pcr < 20 || pcr > 22
}

// resume rebuilds the startup banks from the old ones. Saved PCRs 0..15 are
// copied; the rest are re-initialised at locality 0, and only rebuilt tracked
// PCRs advance the generation.
func (p *pcrState) resume() {
	banks := make([]*pcrBank, 0, len(p.banks))
	for _, old := range p.banks {
		b := &pcrBank{Alg: old.Alg, Digest: old.Digest}
		for pcr := 0; pcr < pcrCount; pcr++ {
			if pcr < resumeSavedPCRs {
				b.Values[pcr] = append([]byte(nil), old.Values[pcr]...)
				continue
			}
			b.Values[pcr] = pcrInit(pcr, old.Digest)
		}
		banks = append(banks, b)
	}
	var delta uint32
	for pcr := resumeSavedPCRs; pcr < pcrCount; pcr++ {
		if resumePCRExtendCounter(pcr) {
			delta++
		}
	}
	p.banks = banks
	p.counter += delta
}

// resume consumes a Shutdown(STATE) marker on this open simulator.
// The dispatcher blocks intervening commands. A host image carries only
// persistent state, so reopening an image always starts a new epoch.
func (s *TPM) resume() error {
	// Reject wrong marker or profile before changing any device state.
	if s.life.closed {
		return ErrClosed
	}
	if !s.profile.platform {
		return wire.Errorf(tpm2.TPMRCValue, "tpmsim: startup STATE requires the platform profile")
	}
	if s.life.shutdown != shutdownState {
		return wire.ParamError(tpm2.TPMRCValue, 1)
	}

	// SU_RESUME keeps STATE_RESET_DATA (null seed, context reservations and
	// sequence counters) and drops RAM-only loaded objects and sessions.
	s.startup.pcr.resume()
	s.startup.objects = newObjectSlots()
	s.startup.sessions = newSessionSlots()
	s.startup.exclusiveAudit = 0
	s.startup.started = true

	s.device.restartCnt++
	s.life.shutdown = shutdownNone
	s.life.elapsedMS = 0
	s.life.testResult = 0
	return nil
}
