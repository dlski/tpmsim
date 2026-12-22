package tpmsim

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// authTimeoutResetBit is the MS reference TPM2B_TIMEOUT flag marking a ticket
// that expires on TPM Reset. The ticket HMAC itself covers the
// timeout without this vendor flag.
const authTimeoutResetBit = uint64(1) << 63

// policySignedDigest extends a policy with the signed/secret authorization
// identity and optional policyRef. The reference's CryptDigestUpdate2B appends
// only the buffer bytes, never the TPM2B length prefix.
func policySignedDigest(alg tpm2.TPMAlgID, cc tpm2.TPMCC, state, authName, policyRef []byte) []byte {
	first := tpmalg.Digest(alg, concat(state, policyCC(cc), authName))
	if first == nil {
		return nil
	}
	return tpmalg.Digest(alg, concat(first, policyRef))
}

// policySignedAuthHash computes the digest a PolicySigned authorization signs:
// H(nonceTPM || expiration || cpHashA || policyRef), using the signature hash
// algorithm and raw field bytes, as the reference does.
func policySignedAuthHash(alg tpm2.TPMAlgID, nonceTPM, cpHashA, policyRef []byte, expiration int32) []byte {
	h, ok := tpmalg.CryptoHash(alg)
	if !ok {
		return nil
	}
	d := h.New()
	d.Write(nonceTPM)
	var exp [4]byte
	binary.BigEndian.PutUint32(exp[:], uint32(expiration))
	d.Write(exp[:])
	d.Write(cpHashA)
	d.Write(policyRef)
	return d.Sum(nil)
}

// policyAuthTimeout is shared by PolicySigned and PolicySecret (Part 3
// §23.2.2). A nonce binds expiration to the session start. Otherwise use
// absolute seconds, retaining the current subsecond part as in ComputeAuthTimeout.
func policyAuthTimeout(s *TPM, sess *session, expiration int32, nonceTPM []byte) uint64 {
	if expiration == 0 {
		return 0
	}
	mag := uint64(expiration)
	if expiration < 0 {
		mag = uint64(-int64(expiration))
	}
	// New absolute timeouts use this clear start as their origin. Saved
	// deadlines and nonce-bound session starts stay on the monotonic axis.
	base := s.startup.policyOriginMS
	origin := base + (s.startup.sessionMS-base)%1000
	if len(nonceTPM) != 0 {
		origin = sess.startedMS
	}
	add := mag * 1000
	if origin > ^uint64(0)-add {
		return ^uint64(0)
	}
	return origin + add
}

// policyAuthCheck applies the common nonce, timeout and cpHash/union checks of
// PolicySigned and PolicyTicket. blameTimeout is parameter 4 for PolicySigned
// and parameter 1 for PolicyTicket; cpHashA is always parameter 2.
func policyAuthCheck(s *TPM, sess *session, nonceTPM, cpHashA []byte, authTimeout uint64, blameTimeout int) error {
	if len(nonceTPM) != 0 && !bytes.Equal(nonceTPM, sess.NonceTPM) {
		return wire.ParamError(tpm2.TPMRCNonce, 1)
	}
	if authTimeout != 0 && authTimeout < s.startup.sessionMS {
		return wire.ParamError(tpm2.TPMRCExpired, blameTimeout)
	}
	if len(cpHashA) != 0 {
		if len(cpHashA) != tpmalg.DigestSize(sess.Hash) {
			return wire.ParamError(tpm2.TPMRCSize, 2)
		}
		if len(sess.Assertions.NameHash) != 0 || len(sess.Assertions.TemplateHash) != 0 ||
			(len(sess.CPHash) != 0 && !bytes.Equal(sess.CPHash, cpHashA)) {
			return wire.Errorf(tpm2.TPMRCCPHash, "tpmsim: conflicting policy command hash")
		}
	}
	return nil
}

// policySignedAuthError moves a parsing or verification parameter blame onto
// the auth parameter (parameter 5) of PolicySigned.
func policySignedAuthError(err error) error {
	if err == nil {
		return nil
	}
	re, ok := err.(*wire.Error)
	if !ok || re.Code&0xc0 != 0xc0 {
		return err
	}
	base := re.Code & 0xbf
	return wire.Errorf(wire.Format1(base, 1, 5), "%s", re.Error())
}

// parsePolicySignedSignature accepts the reference's TPM_ALG_NULL signature
// shape for trial sessions, while using the shared signature parser for every
// implemented asymmetric scheme. A real session rejects NULL afterwards.
func parsePolicySignedSignature(r *wire.Reader) (parsedExternalSignature, error) {
	if r.Remaining() < 2 {
		r.Fail()
		return parsedExternalSignature{}, r.Err()
	}
	start := *r
	alg := tpm2.TPMAlgID(r.U16())
	if r.Err() != nil {
		return parsedExternalSignature{}, r.Err()
	}
	if alg == tpm2.TPMAlgNull {
		return parsedExternalSignature{alg: tpm2.TPMAlgNull}, nil
	}
	*r = start
	sig, err := parseExternalSignature(r)
	if err != nil {
		return parsedExternalSignature{}, policySignedAuthError(err)
	}
	return sig, nil
}

// authTicket computes TPMT_TK_AUTH following the reference's TicketComputeAuth.
// The fields are raw buffers (no TPM2B length prefixes); the epoch and reset
// count are covered only for timed tickets, with the reset count additionally
// bound when the timeout carries the expires-on-reset flag.
func (s *TPM) authTicket(tag tpm2.TPMST, hier tpm2.TPMHandle, timeout uint64, expiresOnReset bool, cpHashA, policyRef, authName []byte) []byte {
	mac := hmac.New(sha512.New, s.hierarchyProof(hier))
	var two [2]byte
	binary.BigEndian.PutUint16(two[:], uint16(tag))
	mac.Write(two[:])
	mac.Write(cpHashA)
	mac.Write(policyRef)
	mac.Write(authName)
	var eight [8]byte
	binary.BigEndian.PutUint64(eight[:], timeout)
	mac.Write(eight[:])
	if timeout != 0 {
		mac.Write(s.startup.contexts.epoch[:])
		if expiresOnReset {
			var reset [4]byte
			binary.BigEndian.PutUint32(reset[:], s.device.resetCount)
			mac.Write(reset[:])
		}
	}
	return mac.Sum(nil)
}

// cmdPolicySigned implements TPM2_PolicySigned (Part 3 §23.3).
// The subset covers real and trial sessions, positive/zero/negative expiration
// with the simulator's millisecond policy clock, and real TPM_ST_AUTH_SIGNED
// tickets for negative expiration. Trial sessions ignore nonce, command hash,
// expiration and signature verification, and calculate the policy digest only.
func cmdPolicySigned(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	nonceTPM, err := policySecretB2(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	cpHashA, err := policySecretB2(c.p, 2)
	if err != nil {
		return nil, nil, err
	}
	policyRef, err := policySecretB2(c.p, 3)
	if err != nil {
		return nil, nil, err
	}
	expiration := int32(c.p.U32())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	sig, err := parsePolicySignedSignature(c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	ps, err := policySessionAt(s, c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}

	real := ps.Type == tpm2.TPMSEPolicy
	var authTimeout uint64
	if real {
		authTimeout = policyAuthTimeout(s, ps, expiration, nonceTPM)
		if err := policyAuthCheck(s, ps, nonceTPM, cpHashA, authTimeout, 4); err != nil {
			return nil, nil, err
		}
		if obj.Public == nil || sig.alg == tpm2.TPMAlgNull {
			return nil, nil, wire.ParamError(tpm2.TPMRCScheme, 5)
		}
		authHash := policySignedAuthHash(sig.hash, nonceTPM, cpHashA, policyRef, expiration)
		if authHash == nil {
			return nil, nil, wire.ParamError(tpm2.TPMRCScheme, 5)
		}
		if err := verifySignatureWithPublic(obj.Public, authHash, sig); err != nil {
			return nil, nil, policySignedAuthError(err)
		}
	}

	next := policySignedDigest(ps.Hash, tpm2.TPMCCPolicySigned, ps.Digest, obj.Name, policyRef)
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}

	var timeoutBytes []byte
	ticketHier := tpm2.TPMRHNull
	var ticketDigest []byte
	if real && expiration < 0 {
		expiresOnReset := len(nonceTPM) == 0
		ticketHier = obj.Hierarchy
		ticketDigest = s.authTicket(tpm2.TPMSTAuthSigned, ticketHier, authTimeout, expiresOnReset, cpHashA, policyRef, obj.Name)
		timeout := authTimeout
		if expiresOnReset {
			timeout |= authTimeoutResetBit
		}
		timeoutBytes = binary.BigEndian.AppendUint64(nil, timeout)
	}

	var w wire.Writer
	w.TPM2B(timeoutBytes)
	w.U16(uint16(tpm2.TPMSTAuthSigned))
	w.U32(uint32(ticketHier))
	w.TPM2B(ticketDigest)

	// Commit only after every check and response calculation succeeded.
	ps.Digest = next
	if len(cpHashA) != 0 {
		ps.CPHash = append([]byte(nil), cpHashA...)
	}
	if real && authTimeout != 0 && (ps.deadlineMS == 0 || authTimeout < ps.deadlineMS) {
		ps.deadlineMS = authTimeout
	}
	s.obs.tracePolicyDigest(ps)
	return nil, w.Bytes(), nil
}

// parsePolicyTicketTimeout reads TPM2B_TIMEOUT. Sizes above eight bytes are a
// parameter SIZE error during unmarshalling; shorter sizes are rejected by the
// command body after the session type check.
func parsePolicyTicketTimeout(r *wire.Reader) ([]byte, error) {
	if r.Remaining() < 2 {
		r.Fail()
		return nil, r.Err()
	}
	n := int(r.U16())
	if r.Err() != nil {
		return nil, r.Err()
	}
	if n > 8 {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	b := r.Take(n)
	if r.Err() != nil {
		return nil, r.Err()
	}
	return append([]byte(nil), b...), nil
}

// cmdPolicyTicket implements TPM2_PolicyTicket (Part 3 §23.5).
// The subset validates real-Session tickets produced by PolicySigned
// (TPM_ST_AUTH_SIGNED) and substitutes their timeout, cpHash and policyRef
// extension. Trial sessions are refused, and the ticket's reset/time epoch
// binding makes expires-on-reset tickets fail after TPM Reset.
func cmdPolicyTicket(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	timeoutBytes, err := parsePolicyTicketTimeout(c.p)
	if err != nil {
		return nil, nil, err
	}
	cpHashA, err := policySecretB2(c.p, 2)
	if err != nil {
		return nil, nil, err
	}
	policyRef, err := policySecretB2(c.p, 3)
	if err != nil {
		return nil, nil, err
	}
	authName, err := readExternalB2Max(c.p, maxExternalNameBytes, 4)
	if err != nil {
		return nil, nil, err
	}
	tag := tpm2.TPMST(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if tag != tpm2.TPMSTAuthSigned && tag != tpm2.TPMSTAuthSecret {
		return nil, nil, wire.ParamError(tpm2.TPMRCTag, 5)
	}
	hier := tpm2.TPMHandle(c.p.U32())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if !isExternalHierarchy(hier) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 5)
	}
	ticketDigest, err := readExternalB2Max(c.p, maxDigestSize, 5)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}

	ps, err := policySessionAt(s, c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if ps.Type == tpm2.TPMSETrial {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	if len(timeoutBytes) != 8 {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	timeout := binary.BigEndian.Uint64(timeoutBytes)
	expiresOnReset := timeout&authTimeoutResetBit != 0
	authTimeout := timeout &^ authTimeoutResetBit
	if err := policyAuthCheck(s, ps, nil, cpHashA, authTimeout, 1); err != nil {
		return nil, nil, err
	}
	want := s.authTicket(tag, hier, authTimeout, expiresOnReset, cpHashA, policyRef, authName)
	if !bytes.Equal(want, ticketDigest) {
		return nil, nil, wire.ParamError(tpm2.TPMRCTicket, 5)
	}

	cc := tpm2.TPMCCPolicySigned
	if tag == tpm2.TPMSTAuthSecret {
		cc = tpm2.TPMCCPolicySecret
	}
	next := policySignedDigest(ps.Hash, cc, ps.Digest, authName, policyRef)
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}

	// Commit only after the ticket, restrictions and digest all validated.
	ps.Digest = next
	if len(cpHashA) != 0 {
		ps.CPHash = append([]byte(nil), cpHashA...)
	}
	if authTimeout != 0 && (ps.deadlineMS == 0 || authTimeout < ps.deadlineMS) {
		ps.deadlineMS = authTimeout
	}
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}
