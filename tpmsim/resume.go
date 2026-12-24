package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// On Resume, preserve PCRs 0 through 15 and rebuild the remaining registers at
// the startup locality.
const resumeSavedPCRs = 16

// Rebuilding PCRs 20 through 22 leaves the update counter unchanged.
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

// resume requires a pending Shutdown(STATE) on the same open device. A
// reopened image lacks the live state needed for Resume.
func (s *TPM) resume() error {
	if s.life.closed {
		return ErrClosed
	}
	if !s.profile.platform {
		return wire.Errorf(tpm2.TPMRCValue, "tpmsim: startup STATE requires the platform profile")
	}
	if s.life.shutdown != shutdownState {
		return wire.ParamError(tpm2.TPMRCValue, 1)
	}

	// SU_RESUME keeps STATE_RESET_DATA (null seed and proof, context
	// reservations and sequence counters) and drops RAM-only loaded objects
	// and sessions.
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
