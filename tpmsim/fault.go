package tpmsim

import (
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// activeFault is one installed fault.
type activeFault struct {
	kind      string
	match     func(Request) bool
	unlimited bool
	remaining int
	delay     time.Duration
	removed   bool
	rc        tpm2.TPMRC
	answer    bool
	// substitutes caches one wrong-EK certificate per algorithm for the life
	// of this injection, so every chunk of a read sees the same certificate.
	substitutes map[EKAlg][]byte
}

// substitute returns the wrong-EK certificate this fault serves for alg,
// generating and caching it on first use.
func (f *activeFault) substitute(s *TPM, alg EKAlg) []byte {
	if f.substitutes == nil {
		f.substitutes = map[EKAlg][]byte{}
	}
	if c, ok := f.substitutes[alg]; ok {
		return c
	}
	c := s.wrongEKCert(alg)
	f.substitutes[alg] = c
	return c
}

// isEKCertIndex reports whether h is an EK certificate NV index.
func isEKCertIndex(h tpm2.TPMHandle) bool {
	_, ok := ekAlgForIndex(h)
	return ok
}

// ekAlgForIndex maps an EK certificate NV index to its algorithm.
func ekAlgForIndex(h tpm2.TPMHandle) (EKAlg, bool) {
	switch h {
	case EKRSA2048.nvIndex():
		return EKRSA2048, true
	case EKECCP256.nvIndex():
		return EKECCP256, true
	}
	return 0, false
}

// validFaultKind reports whether kind is one this TPM serves.
func validFaultKind(kind string) bool {
	switch kind {
	case FaultLockout, FaultRetry, FaultNVUnavailable, FaultNVRate, FaultWrongEKCert,
		FaultClockRollback, FaultClockJump, FaultUnexpectedReset, FaultSlow, FaultObjectMemory:
		return true
	}
	_, ok := parseResponseCodeKind(kind)
	return ok
}

// parseResponseCodeKind parses "rc:0x<hex>".
func parseResponseCodeKind(kind string) (tpm2.TPMRC, bool) {
	rest, ok := strings.CutPrefix(kind, "rc:0x")
	if !ok || rest == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(rest, 16, 32)
	if err != nil {
		return 0, false
	}
	return tpm2.TPMRC(v), true
}

// ResponseCodeKind returns the Kind that answers matched commands with rc and
// no response parameters: "rc:0x" and rc in lower-case hex without padding.
func ResponseCodeKind(rc tpm2.TPMRC) string {
	return "rc:0x" + strconv.FormatUint(uint64(rc), 16)
}

// answerCode returns the response code a kind answers with, if it answers.
func answerCode(kind string) (tpm2.TPMRC, bool) {
	switch kind {
	case FaultLockout:
		return tpm2.TPMRCLockout, true
	case FaultRetry:
		return tpm2.TPMRCRetry, true
	case FaultNVUnavailable:
		return tpm2.TPMRCNVUnavailable, true
	case FaultNVRate:
		return tpm2.TPMRCNVRate, true
	case FaultObjectMemory:
		return tpm2.TPMRCObjectMemory, true
	}
	if v, ok := parseResponseCodeKind(kind); ok {
		return v, true
	}
	return 0, false
}

// Inject installs a fault and returns an idempotent removal function.
// Call remove outside Match, after the command returns.
func (s *TPM) Inject(f Fault) (remove func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !validFaultKind(f.Kind) {
		panic("tpmsim: Inject: unknown fault kind " + f.Kind)
	}
	af := &activeFault{
		kind:      f.Kind,
		match:     f.Match,
		unlimited: f.Times <= 0,
		remaining: f.Times,
		delay:     f.Delay,
	}
	if rc, ok := answerCode(f.Kind); ok {
		af.rc, af.answer = rc, true
	}
	s.tests.faults = append(s.tests.faults, af)
	removed := false
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if removed {
			return
		}
		removed = true
		af.removed = true
	}
}

// faultInput is the per-command input to the fault engine.
type faultInput struct {
	unsupported bool // only general fault rules apply to an unavailable command
	req         Request
	da          bool // the command authorizes a DA-protected entity
}

// faultApplies reports whether a kind of fault serves this command at all.
func faultApplies(kind string, in faultInput) bool {
	switch kind {
	case FaultNVUnavailable, FaultNVRate:
		return !in.unsupported && commands[in.req.Command].nvCommand
	case FaultLockout:
		return in.da
	case FaultObjectMemory:
		return in.req.Command == tpm2.TPMCCCreatePrimary || in.req.Command == tpm2.TPMCCLoad
	case FaultWrongEKCert:
		if in.req.Command != tpm2.TPMCCNVRead && in.req.Command != tpm2.TPMCCNVReadPublic {
			return false
		}
		return isEKCertIndex(in.req.NVIndex)
	}
	return true
}

// faultResult is what the fault engine decided for one command. It lasts one
// command and is never stored on the TPM.
type faultResult struct {
	answered   bool
	code       tpm2.TPMRC
	substitute []byte // the wrong-EK certificate to serve, when one was chosen
}

// runFaults applies the installed faults to one command, in injection order.
// A modifying fault acts as it fires and passes the request on; the first
// answering fault ends the request, so later faults never see it. It reports
// the decision and an error when a modifying fault could not act.
//
// A fault's Match callback receives its own copy of the request, so a callback
// that writes to Request.Handles cannot change the command or what a later
// callback and the handler see.
func (s *TPM) runFaults(in faultInput) (faultResult, error) {
	var res faultResult
	for _, f := range s.tests.faults {
		if f.removed {
			continue
		}
		if !faultApplies(f.kind, in) {
			continue
		}
		// A replacement at the same handle is no longer an EK certificate.
		// Leave a one-shot fault available for the next eligible read.
		if f.kind == FaultWrongEKCert {
			if n := s.device.nv.lookup(in.req.NVIndex); n == nil || n.origin != nvProvisionedEK {
				continue
			}
		}
		if !f.unlimited && f.remaining <= 0 {
			continue
		}
		if f.match != nil && !f.match(in.req.copy()) {
			continue
		}
		if !f.unlimited {
			f.remaining--
		}
		s.obs.traceFault(f)
		if f.answer {
			s.logFault(f, in.req, f.rc)
			res.answered, res.code = true, f.rc
			return res, nil
		}
		if err := s.applyFault(f, in.req, &res); err != nil {
			return res, err
		}
	}
	return res, nil
}

// copy returns a Request whose handle slice the caller may freely modify.
func (r Request) copy() Request {
	out := r
	out.Handles = append([]tpm2.TPMHandle(nil), r.Handles...)
	return out
}

// logFault records one fault firing.
func (s *TPM) logFault(f *activeFault, req Request, code tpm2.TPMRC) {
	d := map[string]string{
		"command": commandName(req.Command),
		"seq":     strconv.FormatUint(req.Seq, 10),
	}
	switch f.kind {
	case FaultWrongEKCert:
		d["nv_index"] = strconv.FormatUint(uint64(req.NVIndex), 16)
	case FaultSlow:
		d["delay_ms"] = strconv.FormatInt(f.delay.Milliseconds(), 10)
	}
	if f.answer {
		d["rc"] = strconv.FormatUint(uint64(code), 16)
	}
	s.tests.events = append(s.tests.events, Event{At: s.cfg.clock(), Kind: f.kind, Detail: d})
}

// applyFault applies one modifying fault. It returns an error only when the
// fault cannot act, which the caller reports as TPM_RC_FAILURE.
func (s *TPM) applyFault(f *activeFault, req Request, res *faultResult) error {
	switch f.kind {
	case FaultSlow:
		s.logFault(f, req, 0)
		time.Sleep(f.delay)
	case FaultClockRollback:
		before := s.device.clockMS
		back := uint64(f.delay.Milliseconds())
		if back > s.device.clockMS {
			s.device.clockMS = 0
		} else {
			s.device.clockMS -= back
		}
		s.life.safe = false
		s.logFaultClock(f, req, before)
	case FaultClockJump:
		before := s.device.clockMS
		s.device.clockMS += uint64(f.delay.Milliseconds())
		s.logFaultClock(f, req, before)
	case FaultUnexpectedReset:
		before := s.device.clockMS

		if err := s.start(startReset); err != nil {
			return err
		}
		s.logFaultClock(f, req, before)
	case FaultWrongEKCert:
		if alg, ok := ekAlgForIndex(req.NVIndex); ok {
			res.substitute = f.substitute(s, alg)
		}
		s.logFault(f, req, 0)
	}
	return nil
}

// logFaultClock records a clock-affecting fault firing.
func (s *TPM) logFaultClock(f *activeFault, req Request, before uint64) {
	d := map[string]string{
		"command":      commandName(req.Command),
		"seq":          strconv.FormatUint(req.Seq, 10),
		"clock_before": strconv.FormatUint(before, 10),
		"clock_after":  strconv.FormatUint(s.device.clockMS, 10),
	}
	if f.kind == FaultWrongEKCert {
		d["nv_index"] = strconv.FormatUint(uint64(req.NVIndex), 16)
	}
	s.tests.events = append(s.tests.events, Event{At: s.cfg.clock(), Kind: f.kind, Detail: d})
}
