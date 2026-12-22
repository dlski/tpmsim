package tpmsim

import (
	"encoding/binary"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// TPMA_SESSION bits used by the session audit implementation.
const (
	auditExclusiveAttr uint8 = 0x02
	auditResetAttr     uint8 = 0x04
	auditAttr          uint8 = 0x80
)

// sessionAudit is the audit state carried by an HMAC session. The fields are
// exported so session context images preserve the digest and whether the
// session has ever been initialized as an audit session.
type sessionAudit struct {
	Digest []byte
	Active bool
}

// pendingAudit holds the pre-decryption cpHash and target session for one
// command. Exclusivity and a FlushContext of the exclusive session are also
// staged here so state only changes when the command succeeds.
type pendingAudit struct {
	index          int
	session        *session
	hash           tpm2.TPMAlgID
	cpHash         []byte
	flushExclusive bool
}

// A saved session reserves its handle until load or flush. The audit
// owner follows this reservation independently of observation lifetimes.
func auditSessionKey(sess *session) uint64 { return uint64(sess.Handle) }

// initAuditSession initializes a session for auditing: zero digest of the
// session hash width and no bind entity, as the reference does. The session
// key itself is unchanged.
func initAuditSession(sess *session) {
	sess.Audit.Active = true

	sess.Audit.Digest = make([]byte, tpmalg.DigestSize(sess.Hash))
	sess.BindName = nil
	sess.BindAuth = nil
}

// prepareAudit resolves and validates the single audit session before request
// decryption. The cpHash therefore covers the protected parameter bytes as
// received. Exclusivity is checked only for an already-initialized session
// without auditReset, matching the reference session parser.
func (s *TPM) prepareAudit(c *cmdCtx) error {
	c.audit = nil
	auditIndex := -1
	var auditSess *session
	for i := range c.sessions {
		a := &c.sessions[i]
		if a.attrs&auditAttr == 0 {
			continue
		}
		if auditIndex >= 0 {
			return wire.SessionError(tpm2.TPMRCAttributes, i+1)
		}
		// checkSessionLayout established that this is a loaded HMAC session.
		ps := s.startup.sessions.lookup(a.handle)
		if a.attrs&auditExclusiveAttr != 0 && a.attrs&auditResetAttr == 0 &&
			ps.Audit.Active && s.startup.exclusiveAudit != auditSessionKey(ps) {
			return wire.Errorf(tpm2.TPMRCExclusive, "tpmsim: session is not exclusive for audit")
		}
		auditIndex = i
		auditSess = ps
	}
	if auditIndex >= 0 {
		cpHash, ok := s.commandCPHash(c, auditSess.Hash)
		if !ok {
			return wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported audit session hash algorithm")
		}
		c.audit = &pendingAudit{
			index: auditIndex, session: auditSess,
			hash: auditSess.Hash, cpHash: cpHash,
		}
		return nil
	}
	if c.cc == tpm2.TPMCCFlushContext && len(c.params) == 4 {
		h := tpm2.TPMHandle(binary.BigEndian.Uint32(c.params))
		if s.startup.exclusiveAudit != 0 && s.startup.exclusiveAudit == uint64(h) {
			c.audit = &pendingAudit{index: -1, flushExclusive: true}
		}
	}
	return nil
}

// extendAuditDigest computes H(digestOld || cpHash || rpHash), with the
// constituent digests concatenated without TPM2B size fields.
func extendAuditDigest(alg tpm2.TPMAlgID, old, cpHash, rpHash []byte) ([]byte, bool) {
	h, ok := tpmalg.CryptoHash(alg)
	if !ok {
		return nil, false
	}
	d := h.New()
	d.Write(old)
	d.Write(cpHash)
	d.Write(rpHash)
	return d.Sum(nil), true
}

// auditResponseHash computes H(TPM_RC_SUCCESS || commandCode || response
// parameters) over the response bytes as sent, after parameter encryption.
func auditResponseHash(alg tpm2.TPMAlgID, cc tpm2.TPMCC, response []byte) ([]byte, bool) {
	h, ok := tpmalg.CryptoHash(alg)
	if !ok {
		return nil, false
	}
	d := h.New()
	var header [8]byte
	binary.BigEndian.PutUint32(header[4:8], uint32(cc))
	d.Write(header[:])
	d.Write(response)
	return d.Sum(nil), true
}

// commitAudit updates the audit session after response encryption and before
// responseAuth. It initializes or resets the digest as requested, extends it
// with the saved cpHash and the final rpHash, and records the response session
// attributes. A successful command without an audit session clears exclusivity
// when the command accepts sessions; FlushContext clears it only for the
// flushed session.
func (s *TPM) commitAudit(c *cmdCtx, response []byte) {
	if c.audit == nil || c.audit.index < 0 {
		if (c.audit != nil && c.audit.flushExclusive) ||
			(c.audit == nil && !c.spec.noSessions) {
			s.startup.exclusiveAudit = 0
		}
		return
	}
	p := c.audit
	sess := p.session
	if sess == nil {
		return
	}
	a := &c.sessions[p.index]
	if !sess.Audit.Active || a.attrs&auditResetAttr != 0 {
		initAuditSession(sess)
		s.startup.exclusiveAudit = auditSessionKey(sess)
	} else if s.startup.exclusiveAudit != auditSessionKey(sess) {
		s.startup.exclusiveAudit = 0
	}
	rpHash, ok := auditResponseHash(p.hash, c.cc, response)
	if !ok {
		return
	}
	old := sess.Audit.Digest
	if len(old) != tpmalg.DigestSize(p.hash) {
		old = make([]byte, tpmalg.DigestSize(p.hash))
	}
	next, ok := extendAuditDigest(p.hash, old, p.cpHash, rpHash)
	if !ok {
		return
	}
	sess.Audit.Digest = next
	// auditReset is one-shot; the response reports current exclusivity.
	a.attrs &^= auditResetAttr
	if s.startup.exclusiveAudit == auditSessionKey(sess) {
		a.attrs |= auditExclusiveAttr
	} else {
		a.attrs &^= auditExclusiveAttr
	}
}

// auditTargetSession resolves the HMAC session named by GetSessionAuditDigest.
// TPMI_SH_HMAC rejects non-HMAC handles with TPM_RC_VALUE, an unloaded handle
// reports TPM_RC_REFERENCE_H<n>, and a loaded session not used for audit
// reports TPM_RC_TYPE at handle n.
func auditTargetSession(s *TPM, h tpm2.TPMHandle, n int) (*session, error) {
	if h>>24 != 0x02 {
		return nil, wire.HandleError(tpm2.TPMRCValue, n)
	}
	sess := s.startup.sessions.lookup(h)
	if sess == nil {
		return nil, wire.ReferenceError(n)
	}
	if sess.Type != tpm2.TPMSEHMAC {
		return nil, wire.HandleError(tpm2.TPMRCHandle, n)
	}
	if !sess.Audit.Active {
		return nil, wire.HandleError(tpm2.TPMRCType, n)
	}
	return sess, nil
}

// cmdGetSessionAuditDigest implements TPM2_GetSessionAuditDigest (Part 3
// §18.5). Validate the endorsement administrator and signer, marshal the
// session audit attestation with current exclusivity and digest, then sign it
// through the shared attestation helpers.
func cmdGetSessionAuditDigest(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.handles[0] != tpm2.TPMRHEndorsement {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	signer, err := attestExtraSigner(s, c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	qualifying, err := attestExtraRead2B(c.p, maxAttestExtraData, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := attestExtraParseScheme(c.p, 2)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sc, err := attestExtraResolveScheme(signer, inScheme, 2)
	if err != nil {
		return nil, nil, err
	}
	auditSess, err := auditTargetSession(s, c.handles[2], 3)
	if err != nil {
		return nil, nil, err
	}
	exclusive := s.startup.exclusiveAudit != 0 &&
		s.startup.exclusiveAudit == auditSessionKey(auditSess)
	var w wire.Writer
	s.attestExtraCommon(&w, tpm2.TPMSTAttestSessionAudit, signer, qualifying)
	if exclusive {
		w.U8(1)
	} else {
		w.U8(0)
	}
	w.TPM2B(auditSess.Audit.Digest)
	out, err := s.attestExtraSign(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}
