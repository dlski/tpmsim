package tpmsim

import (
	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// maxEventData is the largest TPM2B_EVENT buffer accepted by the reference.
const maxEventData = 1024

// eventDigests hashes event data in every allocated bank, in bank order.
func (p *pcrState) eventDigests(data []byte) []tpm2.TPMTHA {
	out := make([]tpm2.TPMTHA, 0, len(p.banks))
	for _, b := range p.banks {
		d := tpmalg.Digest(b.Alg, data)
		if d == nil {
			continue
		}
		out = append(out, tpm2.TPMTHA{HashAlg: b.Alg, Digest: d})
	}
	return out
}

// parsePCREventData reads one TPM2B_EVENT, rejecting an oversize buffer before
// reading its contents and requiring the parameter area to end after it.
func parsePCREventData(c *cmdCtx) ([]byte, error) {
	if c.p.Remaining() < 2 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	n := int(c.p.U16())
	if n > maxEventData {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if c.p.Remaining() < n {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	data := append([]byte(nil), c.p.Take(n)...)
	if err := c.endParameters(); err != nil {
		return nil, err
	}
	return data, nil
}

// cmdPCREvent implements TPM2_PCR_Event (Part 3 §22.3).
// Validate the handle and TPM2B_EVENT, hash the event in every allocated bank,
// extend the PCR unless the handle is TPM_RH_NULL, and return those digests in
// bank order.
func cmdPCREvent(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	h := c.handles[0]
	if h != tpm2.TPMRHNull && h > pcrCount-1 {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	data, err := parsePCREventData(c)
	if err != nil {
		return nil, nil, err
	}
	if err := checkExtendLocality(h); err != nil {
		return nil, nil, err
	}
	digests := s.startup.pcr.eventDigests(data)
	s.extendPCRs(h, digests)
	var w wire.Writer
	w.U32(uint32(len(digests)))
	for _, d := range digests {
		w.U16(uint16(d.HashAlg))
		w.Raw(d.Digest)
	}
	return nil, w.Bytes(), nil
}

// cmdPCRReset implements TPM2_PCR_Reset (Part 3 §22.8).
// A real PCR handle is mandatory, and at locality 0 only PCRs 16 and 23 are
// resettable. Reset every bank to zero, record the PCR effects, and advance
// the generation counter once as PCRChanged does.
func cmdPCRReset(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	h := c.handles[0]
	if h == tpm2.TPMRHNull || h > pcrCount-1 {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	idx := int(h)
	if idx != 16 && idx != 23 {
		return nil, nil, wire.Errorf(tpm2.TPMRCLocality, "tpmsim: PCR %d is not resettable at locality 0", idx)
	}
	s.resetPCRs(idx)
	return nil, nil, nil
}
