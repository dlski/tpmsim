package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdPCRExtend implements TPM2_PCR_Extend (Part 3 §22.2).
// Validate every digest before changing the first bank, including for a null PCR.
func cmdPCRExtend(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	h := c.handles[0]
	if h != tpm2.TPMRHNull && h > pcrCount-1 {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	digests, err := wire.ParseDigestValues(c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := checkExtendLocality(h); err != nil {
		return nil, nil, err
	}
	s.extendPCRs(h, digests)
	return nil, nil, nil
}

// cmdPCRRead implements TPM2_PCR_Read (Part 3 §22.4).
// Return one generation and the selected digests in bank and PCR order.
func cmdPCRRead(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	sel, err := wire.ParsePCRSelection(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	var outSel wire.Writer
	outSel.U32(uint32(len(sel.PCRSelections)))
	var values wire.Writer
	var n uint32
	for _, one := range sel.PCRSelections {
		b := s.startup.pcr.bank(one.Hash)
		mask := make([]byte, len(one.PCRSelect))
		for i := 0; i < pcrCount && b != nil; i++ {
			if i/8 >= len(one.PCRSelect) || one.PCRSelect[i/8]&(1<<uint(i%8)) == 0 {
				continue
			}
			if n >= maxPCRReadDigests {
				break
			}
			mask[i/8] |= 1 << uint(i%8)
			values.TPM2B(b.Values[i])
			n++
		}
		outSel.U16(uint16(one.Hash))
		outSel.U8(uint8(len(mask)))
		outSel.Raw(mask)
	}
	var w wire.Writer
	w.U32(s.startup.pcr.generation())
	w.Raw(outSel.Bytes())
	w.U32(n)
	w.Raw(values.Bytes())
	return nil, w.Bytes(), nil
}
