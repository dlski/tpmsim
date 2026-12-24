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

// The second handle selects the index. Check its type before access for
// Increment, SetBits and Extend. Ordinary Write checks access first.
func (c *cmdCtx) nvIndexOfType(store *nvStore, want tpm2.TPMNT) (*nvArea, error) {
	n := store.lookup(c.handles[1])
	if n == nil {
		return nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	if n.Public.Attributes.NT != want {
		return nil, wire.HandleError(tpm2.TPMRCAttributes, 2)
	}
	return n, nil
}

// Check framing here. The transfer limit applies after type and access checks.
func (c *cmdCtx) readNVExtendData() ([]byte, error) {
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
	n, err := c.nvIndexOfType(&s.device.nv, tpm2.TPMNTCounter)
	if err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvWriteAccess); err != nil {
		return nil, nil, err
	}
	next, err := s.device.nv.nextCounter(n)
	if err != nil {
		return nil, nil, err
	}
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
	n, err := c.nvIndexOfType(&s.device.nv, tpm2.TPMNTBits)
	if err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvWriteAccess); err != nil {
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
func cmdNVExtend(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	data, err := c.readNVExtendData()
	if err != nil {
		return nil, nil, err
	}
	n, err := c.nvIndexOfType(&s.device.nv, tpm2.TPMNTExtend)
	if err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvWriteAccess); err != nil {
		return nil, nil, err
	}
	if len(data) > s.profile.nvBufferMax {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	next, err := n.extendedDigest(data)
	if err != nil {
		return nil, nil, err
	}
	s.writeNV(n, 0, next)
	return nil, nil, nil
}

// The first extension uses a zero digest of the length selected by NameAlg.
func (n *nvArea) extendedDigest(data []byte) ([]byte, error) {
	h, ok := tpmalg.LookupHash(n.Public.NameAlg)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: NV index 0x%x has an unsupported name algorithm", uint32(n.Index))
	}
	old := make([]byte, h.Size())
	if n.Written {
		copy(old, n.Data)
	}
	d := h.New()
	d.Write(old)
	d.Write(data)
	return d.Sum(nil), nil
}
