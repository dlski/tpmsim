package tpmsim

import (
	"crypto/rand"
	"fmt"
	"io"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// startKind names one TPM start transition. It is the only input the counter
// and safety logic accepts, so every path that starts the TPM agrees.
type startKind int

const (
	startManufacture startKind = iota // first start of a freshly built TPM
	startReset                        // a TPM Reset: _TPM_Init then Startup(CLEAR)
	startRestart                      // a TPM Restart: Shutdown(STATE) then Startup(CLEAR)
	startUnorderly                    // a start with no orderly shutdown before it
)

// The null seed survives in-place platform restarts but never enters a host image.
const nullSeedSize = 32

// Every caller other than the host shortcuts has already accounted for time
// at command entry or is opening a fresh instance.
func (s *TPM) start(kind startKind) error {
	seed, err := s.startSeed(kind)
	if err != nil {
		return err
	}
	s.commitStart(kind, seed)
	return nil
}

// TCG Part 1 §§9.2, 27. A platform restart keeps STATE_RESET_DATA.
// Opening an image has no such state. Enrollment keeps its original contract.
func (s *TPM) keepsResetState(kind startKind) bool {
	return kind == startRestart && s.profile.platform && s.startup.nullSeed != nil
}

// Prepare the only fallible input before publishing a start.
func (s *TPM) startSeed(kind startKind) ([]byte, error) {
	if s.keepsResetState(kind) {
		return s.startup.nullSeed, nil
	}
	seed := make([]byte, nullSeedSize)
	if _, err := io.ReadFull(s.cfg.rand, seed); err != nil {
		return nil, fmt.Errorf("tpmsim: drawing the null seed: %w", err)
	}
	return seed, nil
}

// Startup(CLEAR) discards loaded resources and reinitializes all PCRs.
// Only a reset also discards ordinary saved contexts. Startup(STATE) uses resume.
func (s *TPM) commitStart(kind startKind, nullSeed []byte) {
	switch kind {
	case startManufacture:
		s.device.resetCount, s.device.restartCnt, s.life.safe = 0, 0, true
	case startReset:
		s.device.resetCount++
		s.device.restartCnt = 0
		s.life.safe = true
	case startRestart:
		s.device.restartCnt++
		s.life.safe = true
	case startUnorderly:
		s.device.resetCount++
		s.device.restartCnt = 0
		s.life.safe = false
	}
	s.life.shutdown = shutdownNone
	s.life.elapsedMS = 0
	s.life.testResult = 0
	if s.profile.platform {
		s.device.nv.startupClear()
		s.device.da.clearZeroRecovery(s.device.daConfig.limits())
	}
	// Saved policy sessions must see a generation change even if PCR bytes repeat.
	keepReset := s.keepsResetState(kind)
	s.startup.pcr.start(s.device.allocation, keepReset)
	if keepReset {
		s.startup.contexts.clearThrough = s.startup.contexts.objectSeq
	} else {
		s.startup.contexts = contextState{saved: make(map[tpm2.TPMHandle]savedSession)}
		rand.Read(s.startup.contexts.epoch[:])
		s.startup.sessionMS = 0
	}
	s.startup.policyOriginMS = s.startup.sessionMS
	s.startup.hier = hierarchyStartup{}
	s.life.rateCarry = 0
	s.startup.nullSeed = nullSeed
	s.startup.objects = newObjectSlots()
	s.startup.sessions = newSessionSlots()
	s.startup.exclusiveAudit = 0
	s.startup.started = true
}

// advanceClock folds elapsed wall time into the clock and the dictionary-attack
// timers. It is called once per command and when saving device state. Inspection is passive.
// The high-water mark in lastRun is never moved backwards, so a clock that runs
// backwards leaves the counter unchanged and the lost time is not re-added.
func (s *TPM) advanceClock() {
	now := s.cfg.clock()
	d := now.Sub(s.life.lastRun)
	if d <= 0 {
		return
	}
	ms := d.Milliseconds()
	if ms <= 0 {
		return
	}
	advance := s.life.adjustElapsed(uint64(ms))
	if advance > ^uint64(0)-s.device.clockMS {
		advance = ^uint64(0) - s.device.clockMS
	}
	s.device.clockMS += advance
	s.life.elapsedMS += advance
	s.startup.sessionMS += advance
	s.life.lastRun = s.life.lastRun.Add(time.Duration(ms) * time.Millisecond)
	s.device.da.advance(advance, s.device.daConfig.limits(), s.profile.platform)
}
