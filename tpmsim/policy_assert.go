package tpmsim

import (
	"bytes"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// policyAssertions is the non-digest state of a policy session. The fields are
// exported so context blobs preserve them through gob. CPHash stays in
// session.CPHash because PolicySecret and PolicyCpHash share that restriction.
type policyAssertions struct {
	AuthValue      bool
	Password       bool
	Locality       uint8
	PPRequired     bool
	NameHash       []byte
	TemplateHash   []byte
	ParameterHash  []byte
	NVWritten      bool
	NVWrittenState bool
}

// Part 3 §§23.13–14, 23.21 and 23.24 share one restriction slot.
// A repeated cpHash can only reuse the identical cpHash.
func (ps *session) hasHashRestriction() bool {
	a := ps.Assertions
	return len(ps.BindName) != 0 || len(ps.CPHash) != 0 || len(a.NameHash) != 0 || len(a.TemplateHash) != 0 || len(a.ParameterHash) != 0
}

func (ps *session) conflictsWithCPHash(hash []byte) bool {
	return ps.hasHashRestriction() && !bytes.Equal(ps.CPHash, hash)
}

// extendPolicyAssertion updates the session digest. Commit the corresponding
// restriction only after this succeeds.
func extendPolicyAssertion(ps *session, cc tpm2.TPMCC, body []byte) error {
	next := tpmalg.Digest(ps.Hash, concat(ps.Digest, policyCC(cc), body))
	if next == nil {
		return wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest = next
	return nil
}

// cmdPolicyCpHash implements TPM2_PolicyCpHash (Part 3 §23.13).
// Bind the policy to one command hash. The hash uses the same session slot as
// PolicySecret, so equal repeats extend the digest while a different value or
// another union assertion conflicts.
func cmdPolicyCpHash(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	cpHash, err := c.p.BoundedTPM2B(maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	// TCG requires the exact digest size for the session's authHash, trial or real.
	if len(cpHash) != tpmalg.DigestSize(ps.Hash) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if ps.conflictsWithCPHash(cpHash) {
		return nil, nil, wire.Errorf(tpm2.TPMRCCPHash, "tpmsim: conflicting policy cpHash")
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyCpHash, cpHash); err != nil {
		return nil, nil, err
	}
	ps.CPHash = append([]byte(nil), cpHash...)
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyNameHash implements TPM2_PolicyNameHash (Part 3 §23.14).
// The nameHash occupies the same union slot as cpHash/templateHash. Any
// second call, even with the same value, is a TPM_RC_CPHASH conflict.
func cmdPolicyNameHash(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	nameHash, err := c.p.BoundedTPM2B(maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if len(nameHash) != tpmalg.DigestSize(ps.Hash) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if ps.hasHashRestriction() {
		return nil, nil, wire.Errorf(tpm2.TPMRCCPHash, "tpmsim: conflicting policy nameHash")
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyNameHash, nameHash); err != nil {
		return nil, nil, err
	}
	ps.Assertions.NameHash = append([]byte(nil), nameHash...)
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyTemplate implements TPM2_PolicyTemplate (Part 3 §23.21).
// Repeated equal templates extend the digest; a different template is a value
// error, and another union assertion is a cpHash conflict before size checks.
func cmdPolicyTemplate(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	templateHash, err := c.p.BoundedTPM2B(maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if len(ps.Assertions.TemplateHash) != 0 {
		if !bytes.Equal(ps.Assertions.TemplateHash, templateHash) {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
	} else if ps.hasHashRestriction() {
		return nil, nil, wire.Errorf(tpm2.TPMRCCPHash, "tpmsim: conflicting policy templateHash")
	}
	if len(templateHash) != tpmalg.DigestSize(ps.Hash) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyTemplate, templateHash); err != nil {
		return nil, nil, err
	}
	ps.Assertions.TemplateHash = append([]byte(nil), templateHash...)
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyAuthValue implements TPM2_PolicyAuthValue (Part 3 §23.17).
// Add the command to the digest and require an HMAC containing the authValue.
func cmdPolicyAuthValue(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyAuthValue, nil); err != nil {
		return nil, nil, err
	}
	ps.Assertions.AuthValue = true
	ps.Assertions.Password = false
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyPassword implements TPM2_PolicyPassword (Part 3 §23.18).
// TCG hashes TPM_CC_PolicyAuthValue for PolicyPassword as well, then selects
// plaintext password authorization instead of an HMAC.
func cmdPolicyPassword(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyAuthValue, nil); err != nil {
		return nil, nil, err
	}
	ps.Assertions.Password = true
	ps.Assertions.AuthValue = false
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyLocality implements TPM2_PolicyLocality (Part 3 §23.8).
// Normal localities intersect as a bitmask; extended localities must match.
// The digest covers the supplied locality byte, while the state keeps the
// merged restriction.
func cmdPolicyLocality(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	locality := c.p.U8()
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if locality == 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCRange, 1)
	}
	prev := ps.Assertions.Locality
	if prev != 0 && ((prev < 32) != (locality < 32)) {
		return nil, nil, wire.ParamError(tpm2.TPMRCRange, 1)
	}
	next := prev
	if locality < 32 {
		if next == 0 {
			next = 0x1f
		}
		next &= locality
		if next == 0 {
			return nil, nil, wire.ParamError(tpm2.TPMRCRange, 1)
		}
	} else {
		if next != 0 && next != locality {
			return nil, nil, wire.ParamError(tpm2.TPMRCRange, 1)
		}
		next = locality
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyLocality, []byte{locality}); err != nil {
		return nil, nil, err
	}
	ps.Assertions.Locality = next
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyPhysicalPresence implements TPM2_PolicyPhysicalPresence (Part 3 §23.12).
// Defer the presence check until authorization. The simulator has no asserted
// presence signal.
func cmdPolicyPhysicalPresence(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyPhysicalPresence, nil); err != nil {
		return nil, nil, err
	}
	ps.Assertions.PPRequired = true
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyNVWritten implements TPM2_PolicyNvWritten (Part 3 §23.20).
// TPMI_YES_NO is restricted to 0/1; repeated equal values extend the digest,
// and a conflicting value is reported against writtenSet.
func cmdPolicyNVWritten(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	written := c.p.U8()
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if written > 1 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	wantWritten := written == 1
	if ps.Assertions.NVWritten && ps.Assertions.NVWrittenState != wantWritten {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyNvWritten, []byte{written}); err != nil {
		return nil, nil, err
	}
	ps.Assertions.NVWritten = true
	ps.Assertions.NVWrittenState = wantWritten
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// checkAssertions enforces the non-digest assertions of a real policy session
// while it authorizes entity h. position is the 1-based authorization index.
// The simulator has one command locality, zero.
func (s *TPM) checkAssertions(c *cmdCtx, ps *session, h tpm2.TPMHandle, position int) error {
	a := &ps.Assertions
	if a.Locality != 0 {
		if a.Locality < 32 {
			if a.Locality&1 == 0 {
				return wire.Errorf(tpm2.TPMRCLocality, "tpmsim: locality 0 is not allowed by policy")
			}
		} else {
			return wire.Errorf(tpm2.TPMRCLocality, "tpmsim: extended locality does not match locality 0")
		}
	}
	if a.PPRequired {
		return wire.SessionError(tpm2.TPMRCPP, position)
	}
	if len(a.NameHash) != 0 {
		hash, ok := tpmalg.CryptoHash(ps.Hash)
		if !ok {
			return wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
		}
		d := hash.New()
		for _, handle := range c.handles {
			d.Write(s.cpHandleName(handle))
		}
		if !bytes.Equal(d.Sum(nil), a.NameHash) {
			return wire.SessionError(tpm2.TPMRCPolicyFail, position)
		}
	}
	if len(a.TemplateHash) != 0 {
		template, ok := policyTemplateParameter(c)
		if !ok {
			return wire.SessionError(tpm2.TPMRCPolicyFail, position)
		}
		hash, ok := tpmalg.CryptoHash(ps.Hash)
		if !ok {
			return wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
		}
		d := hash.New()
		d.Write(template)
		if !bytes.Equal(d.Sum(nil), a.TemplateHash) {
			return wire.SessionError(tpm2.TPMRCPolicyFail, position)
		}
	}
	if a.NVWritten {
		n := s.device.nv.lookup(h)
		if h>>24 != 0x01 || n == nil || n.Public == nil ||
			n.Public.Attributes.Written != a.NVWrittenState {
			return wire.SessionError(tpm2.TPMRCPolicyFail, position)
		}
	}
	return nil
}

// policyTemplateParameter returns the raw inPublic template buffer of a
// creation command. Template assertions apply only to Create, CreatePrimary
// and CreateLoaded.
func policyTemplateParameter(c *cmdCtx) ([]byte, bool) {
	switch c.cc {
	case tpm2.TPMCCCreate, tpm2.TPMCCCreatePrimary, tpm2.TPMCCCreateLoaded:
	default:
		return nil, false
	}
	r := wire.NewReader(c.params)
	r.TPM2B() // inSensitive comes before the template
	if r.Err() != nil {
		return nil, false
	}
	template := r.TPM2B()
	if r.Err() != nil {
		return nil, false
	}
	return template, true
}
