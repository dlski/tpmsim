package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// cmdPolicyDuplicationSelect implements TPM2_PolicyDuplicationSelect (Part 3 §23.15).
// It binds the policy to the object and new-parent Names, records their
// combined nameHash for runtime checking, and restricts the session to
// TPM2_Duplicate.
func cmdPolicyDuplicationSelect(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := policySession(s, c.handles[0])
	if err != nil {
		return nil, nil, err
	}
	objectName, err := readExternalB2Max(c.p, maxExternalNameBytes, 1)
	if err != nil {
		return nil, nil, err
	}
	newParentName, err := readExternalB2Max(c.p, maxExternalNameBytes, 2)
	if err != nil {
		return nil, nil, err
	}
	includeObject := c.p.U8()
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if includeObject > 1 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}

	// The duplication Name hash competes for the same policy restriction
	// as cpHash, nameHash and templateHash. Check for conflicts before
	// replacing either the hash or command code.
	if len(ps.CPHash) != 0 || len(ps.Assertions.NameHash) != 0 || len(ps.Assertions.TemplateHash) != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCPHash, "tpmsim: conflicting policy duplication select state")
	}
	if ps.Command != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandCode, "tpmsim: policy command already selected")
	}

	// The stored nameHash is H_session(objectName || newParentName), without
	// the TPM2B length prefixes, and applies regardless of includeObject.
	nameHash := tpmalg.Digest(ps.Hash, concat(objectName, newParentName))
	if nameHash == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	body := make([]byte, 0, len(objectName)+len(newParentName)+1)
	if includeObject == 1 {
		body = append(body, objectName...)
	}
	body = append(body, newParentName...)
	body = append(body, includeObject)
	if err := extendPolicyAssertion(ps, tpm2.TPMCCPolicyDuplicationSelect, body); err != nil {
		return nil, nil, err
	}
	ps.Assertions.NameHash = nameHash
	ps.Command = tpm2.TPMCCDuplicate
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}
