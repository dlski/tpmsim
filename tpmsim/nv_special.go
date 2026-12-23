package tpmsim

import (
	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// nvSpecialDefinitionValid checks the public area rules for the indexed NV
// types. Counter and Bits values are always one big-endian uint64. An Extend
// index holds a digest in its NameAlg.
func nvSpecialDefinitionValid(pub *tpm2.TPMSNVPublic) error {
	switch pub.Attributes.NT {
	case tpm2.TPMNTOrdinary:
		return nil
	case tpm2.TPMNTCounter, tpm2.TPMNTBits:
		if pub.DataSize != 8 {
			return wire.ParamError(tpm2.TPMRCSize, 2)
		}
		return nil
	case tpm2.TPMNTExtend:
		size := tpmalg.DigestSize(pub.NameAlg)
		if size == 0 {
			return wire.ParamError(tpm2.TPMRCHash, 2)
		}
		if int(pub.DataSize) != size {
			return wire.ParamError(tpm2.TPMRCSize, 2)
		}
		return nil
	default:
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
}

// nvSpecialIndex returns the index at handles[1] after checking that its
// definition has the expected type. Definition and restore enforce size.
func nvSpecialIndex(s *TPM, c *cmdCtx, want tpm2.TPMNT) (*nvArea, error) {
	n := s.device.nv.lookup(c.handles[1])
	if n == nil {
		return nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	if n.Public.Attributes.NT != want {
		return nil, wire.HandleError(tpm2.TPMRCAttributes, 2)
	}
	return n, nil
}

// nvSpecialData reads the sole TPM2B_MAX_NV_BUFFER parameter and rejects a
// truncated or trailing parameter area.
func nvSpecialData(c *cmdCtx) ([]byte, error) {
	if c.p.Remaining() < 2 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	size := int(c.p.U16())
	if c.p.Remaining() < size {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	data := append([]byte(nil), c.p.Take(size)...)
	if err := c.endParameters(); err != nil {
		return nil, err
	}
	return data, nil
}

func nvPutUint64(v uint64) []byte {
	out := make([]byte, 8)
	binary.BigEndian.PutUint64(out, v)
	return out
}

// cmdNVIncrement implements TPM2_NV_Increment (Part 3 §31.8).
// Start an unwritten counter above the device high-water mark, even after deletion.
func cmdNVIncrement(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 0); err != nil {
		return nil, nil, err
	}
	n, err := nvSpecialIndex(s, c, tpm2.TPMNTCounter)
	if err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvWrite); err != nil {
		return nil, nil, err
	}
	next, err := s.device.nv.nextCounter(n)
	if err != nil {
		return nil, nil, err
	}
	// writeNV commits the value and the store advances the high-water mark
	// before recording the single write effect.
	s.writeNV(n, 0, nvPutUint64(next))
	return nil, nil, nil
}

// cmdNVSetBits implements TPM2_NV_SetBits (Part 3 §31.10).
// OR the big-endian mask into the existing value, initially zero.
func cmdNVSetBits(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 8); err != nil {
		return nil, nil, err
	}
	bits := binary.BigEndian.Uint64(c.p.Take(8))
	n, err := nvSpecialIndex(s, c, tpm2.TPMNTBits)
	if err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvWrite); err != nil {
		return nil, nil, err
	}
	var old uint64
	if n.Written {
		old = binary.BigEndian.Uint64(n.Data)
	}
	s.writeNV(n, 0, nvPutUint64(old|bits))
	return nil, nil, nil
}

// cmdNVExtend implements TPM2_NV_Extend (Part 3 §31.9).
// Use NameAlg to hash the previous digest (initially all zeros) followed by the new data.
func cmdNVExtend(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	data, err := nvSpecialData(c)
	if err != nil {
		return nil, nil, err
	}
	n, err := nvSpecialIndex(s, c, tpm2.TPMNTExtend)
	if err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvWrite); err != nil {
		return nil, nil, err
	}
	if len(data) > s.profile.nvBufferMax {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	h, ok := tpmalg.LookupHash(n.Public.NameAlg)
	if !ok {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: NV index 0x%x has an unsupported name algorithm", uint32(n.Index))
	}
	old := make([]byte, h.Size())
	if n.Written {
		copy(old, n.Data)
	}
	d := h.New()
	d.Write(old)
	d.Write(data)
	s.writeNV(n, 0, d.Sum(nil))
	return nil, nil, nil
}
