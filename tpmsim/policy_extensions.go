package tpmsim

import (
	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/policy"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdPolicyCapability implements TPM2_PolicyCapability (Part 3 §23.23).
func cmdPolicyCapability(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	operand, offset, op, err := policyCompareOperand(c)
	if err != nil {
		return nil, nil, err
	}
	if c.p.Remaining() < 4 {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 4)
	}
	capability := tpm2.TPMCap(c.p.U32())
	if c.p.Remaining() < 4 {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 5)
	}
	property := c.p.U32()
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	if ps.Type != tpm2.TPMSETrial {
		actual, err := s.policyProperty(capability, property)
		if err != nil {
			return nil, nil, err
		}
		if err := compareProperty(actual, operand, int(offset), op); err != nil {
			return nil, nil, err
		}
	}

	// Hash the decoded operand without its TPM2B size. The original
	// parameter area can contain ciphertext.
	var input wire.Writer
	input.Raw(operand)
	input.U16(offset)
	input.U16(uint16(op))
	input.U32(uint32(capability))
	input.U32(property)
	args := tpmalg.Digest(ps.Hash, input.Bytes())
	if err := extendPolicyAssertion(ps, wire.CCPolicyCapability, args); err != nil {
		return nil, nil, err
	}
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// GetCapability returns an inclusive range. An immediate assertion may
// compare only the exact requested entry, without the list count.
func (s *TPM) policyProperty(capability tpm2.TPMCap, property uint32) ([]byte, error) {
	switch capability {
	case tpm2.TPMCapAlgs, tpm2.TPMCapECCCurves:
		if property > 0xffff {
			return nil, wire.ParamError(tpm2.TPMRCValue, 5)
		}
	case tpm2.TPMCapHandles, tpm2.TPMCapCommands, tpm2.TPMCapPPCommands,
		tpm2.TPMCapAuditCommands, tpm2.TPMCapTPMProperties, tpm2.TPMCapPCRProperties, tpm2.TPMCapACT:
	case tpm2.TPMCapAuthPolicies:
		if !hierarchyAuthHandle(tpm2.TPMHandle(property)) {
			return nil, wire.ParamError(tpm2.TPMRCHandle, 5)
		}
	default:
		return nil, wire.ParamError(tpm2.TPMRCValue, 4)
	}
	page, _, err := s.capability(capability, property, 1)
	if err != nil {
		return nil, wire.ParamError(tpm2.TPMRCHandle, 5)
	}
	if binary.BigEndian.Uint32(page) == 0 {
		return nil, nil
	}
	entry := page[4:]
	var id uint32
	switch capability {
	case tpm2.TPMCapAlgs, tpm2.TPMCapECCCurves:
		id = uint32(binary.BigEndian.Uint16(entry))
	case tpm2.TPMCapCommands:
		id = binary.BigEndian.Uint32(entry) & 0x2000ffff // vendor bit and command index
	default:
		id = binary.BigEndian.Uint32(entry)
	}
	if id != property {
		return nil, nil
	}
	return entry, nil
}

func compareProperty(actual, operand []byte, offset int, op tpm2.TPMEO) error {
	switch {
	case actual == nil:
		if op == tpm2.TPMEONeq {
			return nil
		}
	case offset > len(actual):
		return wire.ParamError(tpm2.TPMRCValue, 2)
	case len(operand) > len(actual)-offset:
		return wire.ParamError(tpm2.TPMRCSize, 1)
	case policy.Compare(op, actual[offset:offset+len(operand)], operand):
		return nil
	}
	return wire.Errorf(tpm2.TPMRCPolicy, "tpmsim: capability assertion failed")
}

// cmdPolicyParameters implements TPM2_PolicyParameters (Part 3 §23.24).
func cmdPolicyParameters(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	hash, err := c.p.BoundedTPM2B(maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if ps.hasHashRestriction() {
		return nil, nil, wire.Errorf(tpm2.TPMRCCPHash, "tpmsim: policy already has a hash restriction")
	}
	if len(hash) != tpmalg.DigestSize(ps.Hash) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if err := extendPolicyAssertion(ps, wire.CCPolicyParameters, hash); err != nil {
		return nil, nil, err
	}
	ps.Assertions.ParameterHash = hash
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}
