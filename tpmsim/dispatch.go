package tpmsim

import (
	"encoding/binary"

	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// dispatch records at most one trace frame and runs dispatchFrame.
func (s *TPM) dispatch(cmd []byte) []byte {
	if !s.obs.ring.Enabled() {
		return s.dispatchFrame(cmd)
	}
	s.traceBeginCommand(cmd)
	resp := s.dispatchFrame(cmd)
	s.traceFinish(resp)
	return resp
}

// dispatchFrame checks the header, then separates handles, authorizations
// and the transmitted parameters (Part 3 §§5.2–5.5). Test faults can answer
// before authorization. They never receive plaintext from a protected request.
func (s *TPM) dispatchFrame(cmd []byte) []byte {
	if len(cmd) < 10 {
		return errResponse(tpm2.TPMRCCommandSize)
	}
	tag := tpm2.TPMST(binary.BigEndian.Uint16(cmd[0:2]))
	size := binary.BigEndian.Uint32(cmd[2:6])
	cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:10]))
	if size != uint32(len(cmd)) || size < 10 || size > maxCommandSize {
		return errResponse(tpm2.TPMRCCommandSize)
	}
	if tag != tpm2.TPMSTNoSessions && tag != tpm2.TPMSTSessions {
		return errResponse(rcBadTag)
	}

	s.tests.seq++
	s.obs.traceSeq(s.tests.seq)
	req := Request{Command: cc, Seq: s.tests.seq}

	spec, known := commands[cc]
	enabled := known && spec.enabled(s.profile)
	// Between Shutdown and Startup, even an unknown command must leave
	// pending resume state intact. Block it before any modifying fault.
	if s.profile.platform && !s.startup.started && cc != tpm2.TPMCCStartup {
		if !enabled {
			return errResponse(tpm2.TPMRCCommandCode)
		}
		return errResponse(tpm2.TPMRCInitialize)
	}
	if !enabled {
		res, err := s.runFaults(faultInput{req: req, unsupported: true})
		if err != nil {
			return errResponse(tpm2.TPMRCFailure)
		}
		if res.answered {
			return errResponse(res.code)
		}
		return errResponse(tpm2.TPMRCCommandCode)
	}

	// The tag is valid, but this operation forbids an authorization area.
	if tag == tpm2.TPMSTSessions && spec.noSessions {
		return errResponse(tpm2.TPMRCAuthContext)
	}
	body := cmd[10:]
	if spec.handles*4 > len(body) {
		return errResponse(tpm2.TPMRCCommandSize)
	}
	for i := 0; i < spec.handles; i++ {
		req.Handles = append(req.Handles, tpm2.TPMHandle(binary.BigEndian.Uint32(body[i*4:])))
	}
	s.traceHandles(req.Handles)
	rest := body[spec.handles*4:]

	var sessions []authSession
	if tag == tpm2.TPMSTSessions {
		var code tpm2.TPMRC
		sessions, rest, code = s.decodeSessions(spec, rest)
		if code != 0 {
			return errResponse(code)
		}
	}
	if spec.nvIndex != nil {
		req.NVIndex = spec.nvIndex(req.Handles, rest)
	}

	da := len(s.tests.faults) > 0 && s.authorizesDA(spec, req.Handles, sessions)
	res, ferr := s.runFaults(faultInput{req: req, da: da})
	if ferr != nil {
		return errResponse(tpm2.TPMRCFailure)
	}
	if res.answered {
		return errResponse(res.code)
	}

	// A fault can deliberately answer even a request missing its auth area.
	if tag == tpm2.TPMSTNoSessions && len(spec.auth) > 0 {
		return errResponse(tpm2.TPMRCAuthMissing)
	}
	c := &cmdCtx{
		cc: cc, handles: req.Handles, sessions: sessions, spec: spec,
		p: wire.NewReader(rest), req: req, substitute: res.substitute, params: rest,
	}
	return s.handle(c)
}

// handle follows Part 1 §8.2, Figure 2 around one Part 3 action.
// Use the original Names and wire bytes for authorization and audit.
func (s *TPM) handle(c *cmdCtx) []byte {
	if err := s.validateHandleArea(c); err != nil {
		return errResponse(rcOf(err))
	}
	if err := s.checkSessionLayout(c); err != nil {
		return errResponse(rcOf(err))
	}
	if err := s.authorize(c); err != nil {
		return errResponse(rcOf(err))
	}
	if s.profile.platform {
		if err := s.prepareAudit(c); err != nil {
			return errResponse(rcOf(err))
		}
	}

	// Part 1 §18. Only the handler sees decrypted parameters. Reserve the
	// platform response nonces before the first possible command effect.
	if err := s.decryptRequest(c); err != nil {
		return errResponse(rcOf(err))
	}
	if s.profile.platform {
		if err := s.prepareResponseNonces(c); err != nil {
			return errResponse(rcOf(err))
		}
	}

	// The Part 3 action consumes all fields before changing device state.
	handles, params, err := c.spec.run(s, c)
	if err != nil {
		return errResponse(rcOf(err))
	}
	if c.p.Err() != nil {
		return errResponse(rcOf(c.p.Err()))
	}

	// The enrollment profile draws nonces after the action.
	// A failed draw there leaves an observable effect and a failure RC.
	if !s.profile.platform {
		if err := s.prepareResponseNonces(c); err != nil {
			return errResponse(rcOf(err))
		}
	}

	// Part 1 §15.8. Both audit and response HMAC cover the protected bytes.
	params, err = s.encryptResponse(c, params)
	if err != nil {
		return errResponse(rcOf(err))
	}
	if s.profile.platform {
		s.commitAudit(c, params)
	}
	auth := s.responseAuth(c, params)
	return okResponse(len(c.sessions) > 0, handles, params, auth)
}
