package tpmsim

import (
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdGetCapability implements TPM2_GetCapability (Part 3 §30.2).
// Return the requested page of properties for this device profile.
func cmdGetCapability(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	cap := tpm2.TPMCap(c.p.U32())
	prop := c.p.U32()
	count := c.p.U32()
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	data, more, err := s.capability(cap, prop, count)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	if more {
		w.U8(1)
	} else {
		w.U8(0)
	}
	w.U32(uint32(cap))
	w.Raw(data)
	return nil, w.Bytes(), nil
}
