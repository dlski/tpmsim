package tpmsim

import (
	"bytes"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// cmdPolicyOR implements TPM2_PolicyOR (Part 3 §23.6).
// A real policy must already match one branch. The new digest commits to the complete ordered list.
func cmdPolicyOR(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := c.policySession(&s.startup.sessions)
	if err != nil {
		return nil, nil, err
	}
	count := c.p.U32()
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if count < 2 || count > 8 {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	digests := make([][]byte, 0, count)
	for i := uint32(0); i < count; i++ {
		n := int(c.p.U16())
		if c.p.Err() != nil {
			return nil, nil, c.p.Err()
		}
		if n > maxDigestSize {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
		}
		d := append([]byte(nil), c.p.Take(n)...)
		if c.p.Err() != nil {
			return nil, nil, c.p.Err()
		}
		// TCG Part 3 §23.6 allows another digest size. Such an entry
		// contributes to the result but cannot match the current digest.
		digests = append(digests, d)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if ps.Type == tpm2.TPMSEPolicy {
		matched := false
		for _, d := range digests {
			if bytes.Equal(d, ps.Digest) {
				matched = true
				break
			}
		}
		if !matched {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
	}
	buf := make([]byte, tpmalg.DigestSize(ps.Hash))
	buf = append(buf, policyCC(tpm2.TPMCCPolicyOR)...)
	for _, d := range digests {
		buf = append(buf, d...)
	}
	next := tpmalg.Digest(ps.Hash, buf)
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest = next
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}
