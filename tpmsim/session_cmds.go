package tpmsim

import (
	"bytes"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// policySession resolves the policy or trial session in the command's
// registered handle slot. The same one-based position identifies a refusal.
func (c *cmdCtx) policySession(slots *sessionSlots) (*session, error) {
	position := c.spec.sessionHandle
	ps := slots.lookup(c.handles[position-1])
	if ps == nil || (ps.Type != tpm2.TPMSEPolicy && ps.Type != tpm2.TPMSETrial) {
		return nil, wire.HandleError(tpm2.TPMRCHandle, position)
	}
	return ps, nil
}

// policyUpdateDigest uses the contents of authName and policyRef without their
// TPM2B length prefixes.
func policyUpdateDigest(alg tpm2.TPMAlgID, cc tpm2.TPMCC, state, authName, policyRef []byte) []byte {
	first := tpmalg.Digest(alg, concat(state, policyCC(cc), authName))
	if first == nil {
		return nil
	}
	return tpmalg.Digest(alg, concat(first, policyRef))
}

// cmdPolicySecret implements TPM2_PolicySecret (Part 3 §23.4).
// Bind the policy to the authorizing Name, optional command hash and expiration.
func cmdPolicySecret(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	sess, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	nonceTPM, err := c.p.BoundedTPM2B(maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	cpHashA, err := c.p.BoundedTPM2B(maxDigestSize, 2)
	if err != nil {
		return nil, nil, err
	}
	policyRef, err := c.p.BoundedTPM2B(maxDigestSize, 3)
	if err != nil {
		return nil, nil, err
	}
	expiration := int32(c.p.U32())
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	ent, ok := s.entity(c.handles[0])
	if !ok {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	// A trial session ignores nonceTPM, cpHashA and expiration per TCG.
	if sess.Type == tpm2.TPMSEPolicy {
		if len(nonceTPM) != 0 && !bytes.Equal(nonceTPM, sess.NonceTPM) {
			return nil, nil, wire.ParamError(tpm2.TPMRCNonce, 1)
		}
		if len(cpHashA) != 0 && len(cpHashA) != tpmalg.DigestSize(sess.Hash) {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 2)
		}
		if expiration < 0 {
			// PolicySecret does not issue reusable tickets. The platform profile
			// redeems tickets from PolicySigned through PolicyTicket.
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 4)
		}
		deadline := policyAuthTimeout(s, sess, expiration, nonceTPM)
		if deadline != 0 && deadline < s.startup.sessionMS {
			return nil, nil, wire.ParamError(tpm2.TPMRCExpired, 4)
		}
		if len(cpHashA) != 0 && (len(sess.Assertions.NameHash) > 0 || len(sess.Assertions.TemplateHash) > 0 || len(sess.CPHash) != 0 && !bytes.Equal(sess.CPHash, cpHashA)) {
			return nil, nil, wire.Errorf(tpm2.TPMRCCPHash, "tpmsim: conflicting policy command hash")
		}
		if len(cpHashA) != 0 {
			sess.CPHash = cpHashA
		}
		if deadline != 0 && (sess.deadlineMS == 0 || deadline < sess.deadlineMS) {
			sess.deadlineMS = deadline
		}
	}
	sess.Digest = policyUpdateDigest(sess.Hash, tpm2.TPMCCPolicySecret, sess.Digest, ent.name, policyRef)
	s.obs.tracePolicyDigest(sess)
	var w wire.Writer
	w.TPM2B(nil)
	w.U16(uint16(tpm2.TPMSTAuthSecret))
	w.U32(uint32(tpm2.TPMRHNull))
	w.TPM2B(nil)
	return nil, w.Bytes(), nil
}

// cmdPolicyGetDigest implements TPM2_PolicyGetDigest (Part 3 §23.19).
// Read a real or trial policy without consuming the session.
func cmdPolicyGetDigest(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sess, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.TPM2B(sess.Digest)
	return nil, w.Bytes(), nil
}
