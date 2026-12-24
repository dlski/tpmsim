package tpmsim

import (
	"encoding/binary"
	"errors"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

func errResponse(code tpm2.TPMRC) []byte {
	out := make([]byte, 10)
	binary.BigEndian.PutUint16(out[0:2], uint16(tpm2.TPMSTNoSessions))
	binary.BigEndian.PutUint32(out[2:6], 10)
	binary.BigEndian.PutUint32(out[6:10], uint32(code))
	return out
}

func okResponse(sessions bool, handles, params, auth []byte) []byte {
	tag := tpm2.TPMSTNoSessions
	size := 10 + len(handles) + len(params)
	if sessions {
		tag = tpm2.TPMSTSessions
		size += 4 + len(auth)
	}
	out := make([]byte, 0, size)
	out = binary.BigEndian.AppendUint16(out, uint16(tag))
	out = binary.BigEndian.AppendUint32(out, uint32(size))
	out = binary.BigEndian.AppendUint32(out, 0)
	out = append(out, handles...)
	if sessions {
		out = binary.BigEndian.AppendUint32(out, uint32(len(params)))
	}
	out = append(out, params...)
	if sessions {
		out = append(out, auth...)
	}
	return out
}

func (a *authSession) needsResponseHMAC(sess *session) bool {
	return !sess.Assertions.Password && (len(a.auth) != 0 || len(sess.SessionKey) != 0 ||
		a.includeAuth && len(a.responseAuthValue) != 0)
}

// Variable-size actions must check handles and parameters before publishing effects.
func (s *TPM) checkResponseSize(c *cmdCtx, payload int) error {
	if payload > s.responseCapacity(c) {
		return wire.Errorf(tpm2.TPMRCSize, "tpmsim: response exceeds device limit")
	}
	return nil
}

// Enrollment draws its next nonce later, at the same width as the current nonce.
func (s *TPM) responseCapacity(c *cmdCtx) int {
	size := 10
	if len(c.sessions) != 0 {
		size += 4 // parameterSize
	}
	for i := range c.sessions {
		a := &c.sessions[i]
		size += 5 // nonce size, attributes and HMAC size
		sess := s.startup.sessions.lookup(a.handle)
		if sess == nil {
			continue
		}
		size += len(sess.NonceTPM)
		if a.needsResponseHMAC(sess) {
			size += tpmalg.DigestSize(sess.Hash)
		}
	}
	return s.profile.frames.response - size
}

// responseAuth commits the prepared nonces after the response bytes are
// final. Each authorizing policy is consumed or reset exactly once.
func (s *TPM) responseAuth(c *cmdCtx, params []byte) []byte {
	var w wire.Writer
	for _, a := range c.sessions {
		if a.handle == tpm2.TPMRSPW || a.handle == tpm2.TPMRHNull {
			w.TPM2B(nil)
			w.U8(1) // continueSession
			w.TPM2B(nil)
			continue
		}
		sess := s.startup.sessions.lookup(a.handle)
		if sess == nil {
			w.TPM2B(nil)
			w.U8(1)
			w.TPM2B(nil)
			continue
		}
		attrs := a.attrs & (0x01 | decryptParam | encryptParam | auditAttr | auditExclusiveAttr) // continueSession is decided by the caller
		newNonce := a.responseNonce
		var mac []byte
		if a.needsResponseHMAC(sess) {
			key := sess.SessionKey
			if a.includeAuth {
				key = concat(key, a.responseAuthValue)
			}
			mac = sess.responseHMAC(c.cc, params, newNonce, a.nonce, attrs, key)
		}
		w.TPM2B(newNonce)
		w.U8(attrs)
		w.TPM2B(mac)
		sess.NonceTPM = newNonce
		if attrs&0x01 == 0 {
			if s.startup.exclusiveAudit == auditSessionKey(sess) {
				s.startup.exclusiveAudit = 0
			}
			s.obs.traceConsumed(sess)
			s.startup.sessions.remove(sess.Handle)
		} else {
			if sess.Type == tpm2.TPMSEPolicy {
				// A continuing policy session starts a fresh
				// policy after successful use.
				sess.resetPolicy()
				s.obs.tracePolicyDigest(sess)
			}
			s.obs.traceContinued(sess)
		}
	}
	return w.Bytes()
}

func rcOf(err error) tpm2.TPMRC {
	var re *wire.Error
	if errors.As(err, &re) {
		return re.Code
	}
	return tpm2.TPMRCFailure
}
