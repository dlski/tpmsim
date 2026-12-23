package tpmsim

import (
	"encoding/binary"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

const maxCommandSize = 4096

// rcBadTag is TPM_RC_BAD_TAG.
const rcBadTag tpm2.TPMRC = 0x01E

// authSession is one parsed TPMS_AUTH_COMMAND.
type authSession struct {
	policyAuthorized  bool   // true only after policy assertions and request MAC agree
	value             []byte // sessionValue for parameter protection
	includeAuth       bool   // determined with the request Name and binding
	responseAuthValue []byte // an action that replaces authValue updates its own slot
	responseNonce     []byte

	handle tpm2.TPMHandle
	nonce  []byte
	attrs  uint8
	auth   []byte
}

// cmdCtx carries one parsed command to its handler.
type cmdCtx struct {
	audit          *pendingAudit
	commandAuditCP []byte // cpHash for the device-wide audit, nil if unselected
	cc             tpm2.TPMCC
	handles        []tpm2.TPMHandle
	sessions       []authSession
	spec           command // fixed at dispatch for authorization, action and response
	p              *wire.Reader
	req            Request
	// substitute is the wrong-EK certificate this command must serve, chosen
	// by the fault engine and valid for this command only.
	substitute []byte
	// params is the raw parameter area, as sent, for the cpHash of a policy
	// session's request authorization.
	params []byte
}

// decodeSessions consumes exactly authorizationSize bytes. Return the
// untouched parameter area for cpHash, including any encrypted TPM2B.
func (s *TPM) decodeSessions(spec command, rest []byte) ([]authSession, []byte, tpm2.TPMRC) {
	var sessions []authSession
	if len(rest) < 4 {
		return nil, nil, tpm2.TPMRCCommandSize
	}
	authSize := int(binary.BigEndian.Uint32(rest[:4]))
	rest = rest[4:]
	// Part 3 §5.5 requires at least one TPMS_AUTH_COMMAND, even when
	// the command itself needs no authorization. Both TPM2Bs may be empty.
	const minAuthSize = 4 + 2 + 1 + 2 // handle, nonce size, attributes, HMAC size
	if authSize < minAuthSize || authSize > len(rest) {
		return nil, nil, tpm2.TPMRCAuthSize
	}
	ar := wire.NewReader(rest[:authSize])
	for ar.Remaining() > 0 && ar.Err() == nil {
		var a authSession
		a.handle = ar.Handle()
		nonce := ar.TPM2B()
		if ar.Err() == nil && len(nonce) > maxDigestSize {
			return nil, nil, wire.Format1(tpm2.TPMRCSize, 2, len(sessions)+1)
		}
		a.nonce = append([]byte(nil), nonce...)
		a.attrs = ar.U8()
		auth := ar.TPM2B()
		if ar.Err() == nil && len(auth) > maxDigestSize {
			return nil, nil, wire.Format1(tpm2.TPMRCSize, 2, len(sessions)+1)
		}
		a.auth = append([]byte(nil), auth...)
		sessions = append(sessions, a)
	}
	s.traceAuthSessions(sessions)
	if ar.Err() != nil {
		return nil, nil, tpm2.TPMRCAuthSize
	}
	required := len(spec.auth)
	if len(sessions) < required {
		return nil, nil, tpm2.TPMRCAuthMissing
	}
	if len(sessions) > 3 {
		return nil, nil, wire.Format1(tpm2.TPMRCHandle, 2, required+1)
	}
	if len(sessions) > required {
		// Enrollment accepts only authorizing sessions. Platform also
		// admits auxiliary sessions for audit or parameter protection.
		first := sessions[required]
		if !s.profile.platform || (spec.protection == 0 && first.attrs&auditAttr == 0) {
			return nil, nil, wire.Format1(tpm2.TPMRCHandle, 2, required+1)
		}
	}
	return sessions, rest[authSize:], 0
}

// endParameters belongs after the last decoded field and before any
// change to TPM state. A check in the dispatcher would be too late.
func (c *cmdCtx) endParameters() error {
	if c.p.Err() != nil {
		return c.p.Err()
	}
	if c.p.Remaining() != 0 {
		return wire.Errorf(tpm2.TPMRCSize, "tpmsim: trailing parameters")
	}
	return nil
}
