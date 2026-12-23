package tpmsim

import (
	"bytes"

	"github.com/dlski/tpmsim/tpmsim/internal/policy"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// policySessionAt resolves a policy or trial session handle that occupies
// position n in the command handle area.
func policySessionAt(s *TPM, h tpm2.TPMHandle, n int) (*session, error) {
	ps := s.startup.sessions.lookup(h)
	if ps == nil || (ps.Type != tpm2.TPMSEPolicy && ps.Type != tpm2.TPMSETrial) {
		return nil, wire.HandleError(tpm2.TPMRCHandle, n)
	}
	return ps, nil
}

// policyCompareOperand parses TPM2B_OPERAND, offset and TPM_EO, the parameter
// layout shared by PolicyNV and PolicyCounterTimer. OperandB may be at most
// sizeof(TPMU_HA) bytes; each malformed field blames its own parameter.
func policyCompareOperand(c *cmdCtx) ([]byte, uint16, tpm2.TPMEO, error) {
	if c.p.Remaining() < 2 {
		return nil, 0, 0, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	n := int(c.p.U16())
	if n > maxDigestSize {
		return nil, 0, 0, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if c.p.Remaining() < n {
		return nil, 0, 0, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	operandB := append([]byte(nil), c.p.Take(n)...)
	if c.p.Remaining() < 2 {
		return nil, 0, 0, wire.ParamError(tpm2.TPMRCInsufficient, 2)
	}
	offset := c.p.U16()
	if c.p.Remaining() < 2 {
		return nil, 0, 0, wire.ParamError(tpm2.TPMRCInsufficient, 3)
	}
	operation := tpm2.TPMEO(c.p.U16())
	if !policy.ValidOperation(operation) {
		return nil, 0, 0, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	if err := c.endParameters(); err != nil {
		return nil, 0, 0, err
	}
	return operandB, offset, operation, nil
}

// cmdPolicyNV implements TPM2_PolicyNV (Part 3 §23.9).
// A real session checks NV read access, bounds and the comparison before
// extending the digest with the argument hash and current NV Name. A trial
// session skips every live check and only extends with the supplied values.
func cmdPolicyNV(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	operandB, offset, operation, err := policyCompareOperand(c)
	if err != nil {
		return nil, nil, err
	}
	ps, err := policySessionAt(s, c.handles[2], 3)
	if err != nil {
		return nil, nil, err
	}
	n := c.nvView(s, c.handles[1])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}

	// Trial sessions do not read the index or evaluate the condition.
	if ps.Type == tpm2.TPMSEPolicy {
		if err := c.nvAccess(s.profile, 0, n, nvRead); err != nil {
			return nil, nil, err
		}
		if !n.Written {
			return nil, nil, wire.Errorf(tpm2.TPMRCNVUninitialized, "tpmsim: NV index 0x%x is not written", uint32(n.Index))
		}
		if int(offset) > int(n.Public.DataSize) {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
		}
		if int(n.Public.DataSize)-int(offset) < len(operandB) {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
		}
		actual := n.Data[int(offset) : int(offset)+len(operandB)]
		if !policy.Compare(operation, actual, operandB) {
			return nil, nil, wire.Errorf(tpm2.TPMRCPolicy, "tpmsim: PolicyNV comparison failed")
		}
	}

	// The current Name includes the live WRITTEN attribute and covers the
	// complete public area. No policyRef parameter exists for PolicyNV.
	argHash := policy.ArgumentDigest(ps.Hash, operandB, offset, operation)
	next := tpmalg.Digest(ps.Hash, concat(ps.Digest, policyCC(tpm2.TPMCCPolicyNV), argHash, nvName(n)))
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest = next
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// policyAuthorizeNVCheck validates that the NV contents hold a TPMT_HA whose
// algorithm matches the session and whose digest matches the current policy.
func policyAuthorizeNVCheck(ps *session, n *nvArea) error {
	size := int(n.Public.DataSize)
	if limit := 2 + maxDigestSize; size > limit {
		size = limit
	}
	if size > len(n.Data) {
		size = len(n.Data)
	}
	buf := n.Data[:size]
	if len(buf) < 2 {
		return wire.Errorf(tpm2.TPMRCInsufficient, "tpmsim: approved policy NV data is too short")
	}
	alg := tpm2.TPMAlgID(binary.BigEndian.Uint16(buf[:2]))
	if _, ok := tpmalg.LookupHash(alg); !ok {
		return wire.Errorf(tpm2.TPMRCHash, "tpmsim: approved policy NV hash algorithm is not supported")
	}
	digestLen := tpmalg.DigestSize(alg)
	if len(buf) < 2+digestLen {
		return wire.Errorf(tpm2.TPMRCInsufficient, "tpmsim: approved policy NV digest is truncated")
	}
	if alg != ps.Hash {
		return wire.Errorf(tpm2.TPMRCHash, "tpmsim: approved policy hash algorithm does not match the session")
	}
	if !bytes.Equal(buf[2:2+digestLen], ps.Digest) {
		return wire.Errorf(tpm2.TPMRCValue, "tpmsim: approved policy digest does not match the session")
	}
	return nil
}

// cmdPolicyAuthorizeNV implements TPM2_PolicyAuthorizeNV (Part 3 §23.22).
// A real session checks NV read access and that a TPMT_HA in the NV index
// approves the current digest. Both session types then clear the digest and
// replace it with H(0 || TPM_CC_PolicyAuthorizeNV || nvName), discarding the
// approved-policy extension rather than chaining onto it.
func cmdPolicyAuthorizeNV(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	ps, err := policySessionAt(s, c.handles[2], 3)
	if err != nil {
		return nil, nil, err
	}
	n := c.nvView(s, c.handles[1])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}

	// Trial sessions skip the index read and approval-content checks.
	if ps.Type == tpm2.TPMSEPolicy {
		if err := c.nvAccess(s.profile, 0, n, nvRead); err != nil {
			return nil, nil, err
		}
		if !n.Written {
			return nil, nil, wire.Errorf(tpm2.TPMRCNVUninitialized, "tpmsim: NV index 0x%x is not written", uint32(n.Index))
		}
		if err := policyAuthorizeNVCheck(ps, n); err != nil {
			return nil, nil, err
		}
	}

	zero := make([]byte, tpmalg.DigestSize(ps.Hash))
	next := tpmalg.Digest(ps.Hash, concat(zero, policyCC(tpm2.TPMCCPolicyAuthorizeNV), nvName(n)))
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest = next
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// policyTimeInfo returns the canonical 25-byte TPMS_TIME_INFO used as the
// PolicyCounterTimer comparison source.
func policyTimeInfo(s *TPM) []byte {
	var w wire.Writer
	w.U64(s.life.elapsedMS)
	w.U64(s.device.clockMS)
	w.U32(s.device.resetCount)
	w.U32(s.device.restartCnt)
	if s.life.safe {
		w.U8(1)
	} else {
		w.U8(0)
	}
	return w.Bytes()
}

// cmdPolicyCounterTimer implements TPM2_PolicyCounterTimer (Part 3 §23.10).
// Offset and range are checked even for a trial session. A real session also
// compares the selected TPMS_TIME_INFO bytes; both then extend the policy with
// the shared argument hash.
func cmdPolicyCounterTimer(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	operandB, offset, operation, err := policyCompareOperand(c)
	if err != nil {
		return nil, nil, err
	}
	ps, err := policySessionAt(s, c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}

	info := policyTimeInfo(s)
	if int(offset) > len(info) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	if int(offset)+len(operandB) > len(info) {
		return nil, nil, wire.Errorf(tpm2.TPMRCRange, "tpmsim: PolicyCounterTimer comparison exceeds TPMS_TIME_INFO")
	}

	// Trial sessions check the window but skip reading live time and comparing.
	if ps.Type == tpm2.TPMSEPolicy {
		actual := info[int(offset) : int(offset)+len(operandB)]
		if !policy.Compare(operation, actual, operandB) {
			return nil, nil, wire.Errorf(tpm2.TPMRCPolicy, "tpmsim: PolicyCounterTimer comparison failed")
		}
	}

	argHash := policy.ArgumentDigest(ps.Hash, operandB, offset, operation)
	next := tpmalg.Digest(ps.Hash, concat(ps.Digest, policyCC(tpm2.TPMCCPolicyCounterTimer), argHash))
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest = next
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}
