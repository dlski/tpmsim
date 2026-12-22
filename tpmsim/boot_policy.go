package tpmsim

import (
	"bytes"
	"encoding/binary"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// policySession resolves a policy or trial session handle.
func policySession(s *TPM, h tpm2.TPMHandle) (*session, error) {
	ps := s.startup.sessions.lookup(h)
	if ps == nil || (ps.Type != tpm2.TPMSEPolicy && ps.Type != tpm2.TPMSETrial) {
		return nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	return ps, nil
}

func policyCC(cc tpm2.TPMCC) []byte { return binary.BigEndian.AppendUint32(nil, uint32(cc)) }

// parsePolicyPCRSelection requires allocated banks and 3-byte PCR masks.
func parsePolicyPCRSelection(pcr *pcrState, r *wire.Reader) (tpm2.TPMLPCRSelection, error) {
	var sel tpm2.TPMLPCRSelection
	n := r.U32()
	if r.Err() != nil {
		return sel, r.Err()
	}
	// Part 2 Table 128 permits zero selections. Even the empty selection
	// binds a live policy to the generation invalidated by Clear (§24.6).
	if n > 16 {
		return sel, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	for range n {
		one := tpm2.TPMSPCRSelection{Hash: tpm2.TPMAlgID(r.U16())}
		sz := int(r.U8())
		if r.Err() != nil {
			return sel, r.Err()
		}
		one.PCRSelect = append([]byte(nil), r.Take(sz)...)
		if r.Err() != nil {
			return sel, r.Err()
		}
		if sz != wire.PCRSelectMin || pcr.bank(one.Hash) == nil {
			return sel, wire.ParamError(tpm2.TPMRCValue, 2)
		}
		sel.PCRSelections = append(sel.PCRSelections, one)
	}
	return sel, nil
}

// cmdPolicyPCR implements TPM2_PolicyPCR (Part 3 §23.7).
// Bind the policy to selected measurements and remember the live PCR generation.
func cmdPolicyPCR(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := policySession(s, c.handles[0])
	if err != nil {
		return nil, nil, err
	}
	n := int(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if n > maxDigestSize {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	provided := append([]byte(nil), c.p.Take(n)...)
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if n != 0 && n != tpmalg.DigestSize(ps.Hash) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	sel, err := parsePolicyPCRSelection(&s.startup.pcr, c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	digest := s.startup.pcr.digestFor(sel, ps.Hash)
	if ps.Type == tpm2.TPMSEPolicy {
		if ps.PCRCounter != 0 && ps.PCRCounter != s.startup.pcr.generation() {
			return nil, nil, wire.Errorf(tpm2.TPMRCPCRChanged, "tpmsim: PCR values changed since PolicyPCR")
		}
		if len(provided) != 0 && !bytes.Equal(provided, digest) {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
	} else if len(provided) != 0 {
		digest = provided
	}
	next := tpmalg.Digest(ps.Hash, concat(ps.Digest, policyCC(tpm2.TPMCCPolicyPCR), tpm2.Marshal(sel), digest))
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest = next
	if ps.Type == tpm2.TPMSEPolicy {
		ps.PCRCounter = s.startup.pcr.generation()
	}
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyCommandCode implements TPM2_PolicyCommandCode (Part 3 §23.11).
// Bind subsequent authorization to a single command code.
func cmdPolicyCommandCode(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := policySession(s, c.handles[0])
	if err != nil {
		return nil, nil, err
	}
	cc := tpm2.TPMCC(c.p.U32())
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if ps.Command != 0 && ps.Command != cc {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if !s.supportsCommand(cc) {
		return nil, nil, wire.ParamError(tpm2.TPMRCPolicyCC, 1)
	}
	next := tpmalg.Digest(ps.Hash, concat(ps.Digest, policyCC(tpm2.TPMCCPolicyCommandCode), policyCC(cc)))
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest, ps.Command = next, cc
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}

// cmdPolicyRestart implements TPM2_PolicyRestart (Part 3 §11.2).
// Reset assertions and deadlines while keeping the session identity.
func cmdPolicyRestart(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := policySession(s, c.handles[0])
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	ps.resetPolicy()
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}
