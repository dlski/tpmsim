package tpmsim

import (
	"bytes"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// policySecretB2 reads one TPM2B_NONCE or TPM2B_DIGEST field of
// TPM2_PolicySecret, whose largest legal size is sizeof(TPMU_HA).
func policySecretB2(p *wire.Reader, param int) ([]byte, error) {
	n := int(p.U16())
	if p.Err() != nil {
		return nil, p.Err()
	}
	if n > maxDigestSize {
		return nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	b := p.Take(n)
	if p.Err() != nil {
		return nil, p.Err()
	}
	return append([]byte(nil), b...), nil
}

// cmdPolicySecret implements TPM2_PolicySecret (Part 3 §23.4).
// Bind the policy to the authorizing Name, optional command hash and expiration.
func cmdPolicySecret(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	sess := s.startup.sessions.lookup(c.handles[1])
	if sess == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	if sess.Type != tpm2.TPMSEPolicy && sess.Type != tpm2.TPMSETrial {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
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
	// The policy digest uses the session's own hash algorithm, not a fixed one.
	sess.Digest = policySecretDigest(sess.Hash, sess.Digest, ent.name, policyRef)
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
	sess, err := policySession(s, c.handles[0])
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.TPM2B(sess.Digest)
	return nil, w.Bytes(), nil
}
