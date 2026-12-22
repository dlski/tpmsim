package tpmsim

import (
	"example.org/tpmsim/internal/wire"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// pcrSelectMax is PCR_SELECT_MAX for this profile's 24 PCRs.
const pcrSelectMax = (pcrCount + 7) / 8

// supportedPCRBanks returns the PCR banks this profile can allocate, in the
// canonical order the reference reports them.
func supportedPCRBanks() []tpm2.TPMAlgID {
	return []tpm2.TPMAlgID{
		tpm2.TPMAlgSHA1,
		tpm2.TPMAlgSHA256,
		tpm2.TPMAlgSHA384,
		tpm2.TPMAlgSHA512,
	}
}

// pcrAllocation is the persisted bank allocation. An empty or nil Banks list
// means the four default banks.
type pcrAllocation struct {
	Banks []uint16
}

// bankIndex maps a supported PCR hash algorithm to its canonical slot.
func pcrBankIndex(alg tpm2.TPMAlgID) (int, bool) {
	switch alg {
	case tpm2.TPMAlgSHA1:
		return 0, true
	case tpm2.TPMAlgSHA256:
		return 1, true
	case tpm2.TPMAlgSHA384:
		return 2, true
	case tpm2.TPMAlgSHA512:
		return 3, true
	}
	return 0, false
}

// valid reports whether a is a supported allocation. The empty allocation is
// the default four banks; a configured allocation needs at least SHA-256.
func (a pcrAllocation) valid() bool {
	if len(a.Banks) == 0 {
		return true
	}
	var seen [4]bool
	for _, raw := range a.Banks {
		i, ok := pcrBankIndex(tpm2.TPMAlgID(raw))
		if !ok || seen[i] {
			return false
		}
		seen[i] = true
	}
	return seen[1]
}

// build creates fresh startup PCR banks for a, applying pcrInit to every PCR.
// An empty allocation builds the four default banks; an invalid allocation
// builds nothing so callers cannot activate it accidentally.
func (a pcrAllocation) build() []*pcrBank {
	if !a.valid() {
		return nil
	}
	active := pcrAllocateActive(a)
	var banks []*pcrBank
	for i, alg := range supportedPCRBanks() {
		if !active[i] {
			continue
		}
		size := tpmalg.DigestSize(alg)
		b := &pcrBank{Alg: alg, Digest: size}
		for pcr := 0; pcr < pcrCount; pcr++ {
			b.Values[pcr] = pcrInit(pcr, size)
		}
		banks = append(banks, b)
	}
	return banks
}

// pcrAllocateSelection is one structurally valid input row.
type pcrAllocateSelection struct {
	alg  tpm2.TPMAlgID
	mask [pcrSelectMax]byte
}

// parsePCRAllocateSelection reads TPML_PCR_SELECTION with the reference's
// limits: count is bounded by the implemented PCR banks, and sizeofSelect by
// PCR_SELECT_MIN..PCR_SELECT_MAX.
func parsePCRAllocateSelection(c *cmdCtx) ([]pcrAllocateSelection, error) {
	if c.p.Remaining() < 4 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	n := int(c.p.U32())
	banks := supportedPCRBanks()
	if n > len(banks) {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	out := make([]pcrAllocateSelection, 0, n)
	for range n {
		if c.p.Remaining() < 2 {
			return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
		}
		alg := tpm2.TPMAlgID(c.p.U16())
		if c.p.Remaining() < 1 {
			return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
		}
		size := int(c.p.U8())
		if size < wire.PCRSelectMin || size > pcrSelectMax {
			return nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
		if c.p.Remaining() < size {
			return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
		}
		one := pcrAllocateSelection{alg: alg}
		copy(one.mask[:], c.p.Take(size))
		out = append(out, one)
	}
	return out, nil
}

// pcrAllocateMask reports whether mask selects all 24 PCRs (selected true)
// or none (selected false); a partial selection is rejected as ok=false.
func pcrAllocateMask(mask [pcrSelectMax]byte) (selected, ok bool) {
	isAll, isEmpty := true, true
	for _, b := range mask {
		if b != 0xff {
			isAll = false
		}
		if b != 0 {
			isEmpty = false
		}
	}
	return isAll, isAll || isEmpty
}

// pcrAllocateActive decodes the current allocation into canonical slots.
func pcrAllocateActive(a pcrAllocation) [4]bool {
	var active [4]bool
	if len(a.Banks) == 0 {
		return [4]bool{true, true, true, true}
	}
	for _, raw := range a.Banks {
		if i, ok := pcrBankIndex(tpm2.TPMAlgID(raw)); ok {
			active[i] = true
		}
	}
	return active
}

// pcrAllocateSize returns the storage for every selected PCR in active banks.
func pcrAllocateSize(active [4]bool) uint32 {
	var total uint32
	for i, alg := range supportedPCRBanks() {
		if active[i] {
			total += uint32(pcrCount * tpmalg.DigestSize(alg))
		}
	}
	return total
}

// cmdPCRAllocate implements TPM2_PCR_Allocate (Part 3 §22.5).
// Validate the platform handle and whole request, merge each named bank into
// the persisted allocation (full bank selects, zero removes, omitted preserves,
// duplicate last wins), require SHA-256, commit atomically, and report limits.
// The new banks take effect on the next CLEAR reset, not in active startup PCR banks now.
func cmdPCRAllocate(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.handles[0] != tpm2.TPMRHPlatform {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	selections, err := parsePCRAllocateSelection(c)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}

	// Work on a local copy of the allocation; reject the whole request before
	// touching device state if any row is unsupported or partial.
	active := pcrAllocateActive(s.device.allocation)
	for _, one := range selections {
		i, ok := pcrBankIndex(one.alg)
		if !ok {
			return nil, nil, wire.ParamError(tpm2.TPMRCHash, 1)
		}
		selected, ok := pcrAllocateMask(one.mask)
		if !ok {
			return nil, nil, wire.Errorf(tpm2.TPMRCPCR, "tpmsim: PCR bank 0x%x must be allocated as all 24 PCRs or none", uint16(one.alg))
		}
		active[i] = selected
	}
	if !active[1] {
		return nil, nil, wire.Errorf(tpm2.TPMRCPCR, "tpmsim: SHA-256 PCR bank is required")
	}

	// Commit the canonical bank list in one assignment.
	var banks []uint16
	for i, alg := range supportedPCRBanks() {
		if active[i] {
			banks = append(banks, uint16(alg))
		}
	}
	s.device.allocation = pcrAllocation{Banks: banks}

	// Report limits and space use from the committed allocation.
	var allBanks [4]bool
	for i := range allBanks {
		allBanks[i] = true
	}
	var w wire.Writer
	w.U8(1) // allocationSuccess
	w.U32(pcrCount)
	w.U32(pcrAllocateSize(active))
	w.U32(pcrAllocateSize(allBanks))
	return nil, w.Bytes(), nil
}
