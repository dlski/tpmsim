package tpmsim

import (
	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// pcrCount is the number of PCRs in every allocated bank.
const pcrCount = 24

// Each clear start rebuilds 24 PCRs. This profile counts all but PCR 20–22.
// Reset begins at zero, restart continues the preceding generation.
const pcrStartupCounter = 21

// maxPCRReadDigests is the number of PCR digests one TPM2_PCR_Read returns.
const maxPCRReadDigests = 8

// A PCR selection numbers bits from the low bit of each byte.
// Ignore bits beyond the implemented PCRs even in a wider request.
type pcrMask []byte

func (m pcrMask) indices(yield func(int) bool) {
	for i := range min(pcrCount, len(m)*8) {
		if m[i/8]&(1<<uint(i%8)) == 0 {
			continue
		}
		if !yield(i) {
			return
		}
	}
}

func (m pcrMask) set(i int) {
	m[i/8] |= 1 << uint(i%8)
}

// pcrState owns the active startup PCR banks and their update generation.
// Pending bank allocation stays in persistent state.
type pcrState struct {
	auth    []byte
	banks   []*pcrBank
	counter uint32
}

// pcrChange is one observable bank/index result after a PCR state change.
// value is the digest committed by this change, not a later mutation.
type pcrChange struct {
	bank  tpm2.TPMAlgID
	index int
	value []byte
}

// pcrInit returns the startup value of PCR i at locality 0: PCRs 17 to 22
// start at all ones, the rest at zero.
func pcrInit(i, size int) []byte {
	v := make([]byte, size)
	if i >= 17 && i <= 22 {
		for j := range v {
			v[j] = 0xff
		}
	}
	return v
}

func (p *pcrState) bank(alg tpm2.TPMAlgID) *pcrBank {
	for _, b := range p.banks {
		if b.Alg == alg {
			return b
		}
	}
	return nil
}

func (p *pcrState) generation() uint32 { return p.counter }

// changed advances the generation for a command that invalidates PCR policies
// without modifying a PCR, such as Clear.
func (p *pcrState) changed() { p.counter++ }

// start replaces the active banks from the persistent allocation. A restart
// keeps the preceding generation; any other start begins at the initial count.
func (p *pcrState) start(allocation pcrAllocation, keepGeneration bool) {
	p.auth = nil
	p.banks = allocation.build()
	if keepGeneration {
		p.counter += pcrStartupCounter
	} else {
		p.counter = pcrStartupCounter
	}
}

// All three extension commands validate the handle before checking locality.
// Locality is the last refusal before the running hash or a bank can change.
func checkExtendLocality(index tpm2.TPMHandle) error {
	if index >= 17 && index <= 22 {
		return wire.Errorf(tpm2.TPMRCLocality, "tpmsim: PCR %d is not extendable at locality 0", index)
	}
	return nil
}

// extend commits validated digests in input order. Part 3 §22.1 counts each
// actual bank extension. A null handle validates algorithms only, and a digest
// for an unallocated bank has no effect. Changes are returned only when the
// caller will observe them, so tracing off avoids retaining each digest.
func (p *pcrState) extend(index tpm2.TPMHandle, digests []tpm2.TPMTHA, observe bool) []pcrChange {
	if index == tpm2.TPMRHNull {
		return nil
	}
	var changes []pcrChange
	for _, d := range digests {
		bank := p.bank(d.HashAlg)
		if bank == nil {
			continue
		}
		h, ok := tpmalg.LookupHash(bank.Alg)
		if !ok {
			continue
		}
		state := h.New()
		state.Write(bank.Values[index])
		state.Write(d.Digest)
		value := state.Sum(nil)
		bank.Values[index] = value
		p.counter++
		if observe {
			changes = append(changes, pcrChange{bank: bank.Alg, index: int(index), value: value})
		}
	}
	return changes
}

// reset zeroes one index in every active bank in bank order and advances the
// generation once for the operation. Changes are returned only for observation.
func (p *pcrState) reset(index int, observe bool) []pcrChange {
	var changes []pcrChange
	for _, b := range p.banks {
		value := make([]byte, b.Digest)
		b.Values[index] = value
		if observe {
			changes = append(changes, pcrChange{bank: b.Alg, index: index, value: value})
		}
	}
	p.counter++
	return changes
}

// extendPCRs commits validated digests through startup PCR state, then records
// one effect for each actual bank extension in digest order.
func (s *TPM) extendPCRs(index tpm2.TPMHandle, digests []tpm2.TPMTHA) {
	changes := s.startup.pcr.extend(index, digests, s.obs.active != nil)
	s.obs.tracePCRChanges(changes)
}

// resetPCRs resets one validated resettable index and records each bank effect.
func (s *TPM) resetPCRs(index int) {
	changes := s.startup.pcr.reset(index, s.obs.active != nil)
	s.obs.tracePCRChanges(changes)
}

func (o *observationState) tracePCRChanges(changes []pcrChange) {
	for _, c := range changes {
		o.tracePCRExtend(c.bank, c.index, c.value)
	}
}

// digestFor hashes the selected PCR values as one stream in selection order.
// The operation supplies hashAlg independently of each bank's algorithm.
func (p *pcrState) digestFor(sel tpm2.TPMLPCRSelection, hashAlg tpm2.TPMAlgID) []byte {
	var concat []byte
	for _, one := range sel.PCRSelections {
		b := p.bank(one.Hash)
		if b == nil {
			continue
		}
		for i := range pcrMask(one.PCRSelect).indices {
			concat = append(concat, b.Values[i]...)
		}
	}
	return tpmalg.Digest(hashAlg, concat)
}
