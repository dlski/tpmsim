package tpmsim

import (
	"hash"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// maxSequenceBuffer is the reference's MAX_DIGEST_BUFFER, the largest
// TPM2B_MAX_BUFFER a sequence command accepts.
const maxSequenceBuffer = 1024

// sequenceState is the streaming state of a hash or event sequence object.
// Authorization lives in object.Auth; input bytes are only ever fed into the
// streaming hash states, never retained.
type sequenceState struct {
	outer hash.Hash     // HMAC outer state. A keyed sequence cannot issue a ticket.
	alg   tpm2.TPMAlgID // TPM_ALG_NULL identifies an event sequence
	event bool
	state hash.Hash // hash sequence state; nil for an event sequence

	banks []sequenceBank // event sequence state, one per active PCR bank

	firstBlock bool // reference ticket-safe check is only for the first block
	ticketSafe bool
}

// sequenceBank is one bank's streaming state in an event sequence.
type sequenceBank struct {
	alg   tpm2.TPMAlgID
	state hash.Hash
}

// addSequence reserves the lowest free transient object slot for a sequence.
// A sequence has no public area or Name and keeps its authorization value in
// object.Auth. Event sequences stream every active PCR bank, not a fixed list.
func (s *TPM) addSequence(alg tpm2.TPMAlgID, auth []byte) (*object, error) {
	state := &sequenceState{alg: alg, event: alg == tpm2.TPMAlgNull}
	if state.event {
		for _, b := range s.startup.pcr.banks {
			h, ok := tpmalg.LookupHash(b.Alg)
			if !ok {
				return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: event sequence hash %d unavailable", b.Alg)
			}
			state.banks = append(state.banks, sequenceBank{alg: b.Alg, state: h.New()})
		}
	} else {
		h, ok := tpmalg.LookupHash(alg)
		if !ok {
			return nil, wire.ParamError(tpm2.TPMRCHash, 2)
		}
		state.state = h.New()
	}
	handle, ok := s.startup.objects.allocate(s.cfg.maxObjects)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCObjectMemory, "tpmsim: no transient object slots")
	}
	obj := &object{
		Auth:      append([]byte(nil), auth...),
		Hierarchy: tpm2.TPMRHNull,
		sequence:  state,
	}
	s.installTransient(handle, obj)
	return obj, nil
}

// sequenceAt resolves a transient sequence object and reports TPM_RC_MODE at
// handle index n when the loaded object is an ordinary key or other object.
func (s *TPM) sequenceAt(h tpm2.TPMHandle, n int) (*object, *sequenceState, error) {
	obj, err := s.objectAt(h, n)
	if err != nil {
		return nil, nil, err
	}
	if obj.sequence == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCMode, n)
	}
	return obj, obj.sequence, nil
}

// flushSequence releases a completed sequence and records the reuse of its
// transient slot. Its streaming state is discarded with the slot.
func (s *TPM) flushSequence(obj *object) {
	if removed := s.startup.objects.remove(obj.Handle); removed != nil {
		s.obs.traceFlushedObject(removed)
	}
}

// sequenceB2 reads a bounded TPM2B parameter and reports TPM_RC_SIZE at the
// 1-based parameter number when it exceeds limit.
func sequenceB2(p *wire.Reader, limit, param int) ([]byte, error) {
	n := int(p.U16())
	if p.Err() != nil {
		return nil, p.Err()
	}
	if n > limit {
		return nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	b := p.Take(n)
	if p.Err() != nil {
		return nil, p.Err()
	}
	return append([]byte(nil), b...), nil
}

// sequenceTicketSafe mirrors the reference TicketIsSafe: a block shorter than
// TPM_GENERATED_VALUE or beginning with it is not safe for a ticket.
func sequenceTicketSafe(data []byte) bool {
	return len(data) >= 4 && !isGeneratedPrefix(data)
}

// cmdHashSequenceStart implements TPM2_HashSequenceStart (Part 3 §17.4).
// Parse the auth value and algorithm, allocate a sequence slot, and return its
// transient handle. TPM_ALG_NULL starts an event sequence.
func cmdHashSequenceStart(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	auth, err := sequenceB2(c.p, maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	alg := tpm2.TPMAlgID(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if alg != tpm2.TPMAlgNull {
		if _, ok := tpmalg.LookupHash(alg); !ok {
			return nil, nil, wire.ParamError(tpm2.TPMRCHash, 2)
		}
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	obj, err := s.addSequence(alg, auth)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.U32(uint32(obj.Handle))
	return w.Bytes()[:4], nil, nil
}

// cmdSequenceUpdate implements TPM2_SequenceUpdate (Part 3 §17.7).
// Validate the handle and buffer first, then stream the block into either the
// one hash algorithm or every active PCR bank of an event sequence.
func cmdSequenceUpdate(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	buffer, err := sequenceB2(c.p, maxSequenceBuffer, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	_, seq, err := s.sequenceAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if seq.event {
		for i := range seq.banks {
			seq.banks[i].state.Write(buffer)
		}
		return nil, nil, nil
	}
	if !seq.firstBlock {
		seq.firstBlock = true
		seq.ticketSafe = sequenceTicketSafe(buffer)
	}
	seq.state.Write(buffer)
	return nil, nil, nil
}

// cmdSequenceComplete implements TPM2_SequenceComplete (Part 3 §17.8).
// Only a hash sequence can complete here. Finalize the stream, apply the
// reference first-block ticket rule, and release the sequence on success.
func cmdSequenceComplete(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	buffer, err := sequenceB2(c.p, maxSequenceBuffer, 1)
	if err != nil {
		return nil, nil, err
	}
	hierarchy := tpm2.TPMHandle(c.p.U32())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	switch hierarchy {
	case tpm2.TPMRHOwner, tpm2.TPMRHPlatform, tpm2.TPMRHEndorsement, tpm2.TPMRHNull:
	default:
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	obj, seq, err := s.sequenceAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if seq.event {
		return nil, nil, wire.HandleError(tpm2.TPMRCMode, 1)
	}
	if !seq.firstBlock {
		seq.firstBlock = true
		seq.ticketSafe = sequenceTicketSafe(buffer)
	}
	seq.state.Write(buffer)
	digest := seq.state.Sum(nil)
	if seq.outer != nil {
		seq.outer.Write(digest)
		digest = seq.outer.Sum(nil)
	}

	var w wire.Writer
	w.TPM2B(digest)
	w.U16(uint16(tpm2.TPMSTHashCheck))
	if hierarchy == tpm2.TPMRHNull || seq.outer != nil || !seq.ticketSafe {
		w.U32(uint32(tpm2.TPMRHNull))
		w.TPM2B(nil)
	} else {
		w.U32(uint32(hierarchy))
		w.TPM2B(s.hashCheckTicket(hierarchy, seq.alg, digest))
	}
	s.flushSequence(obj)
	return nil, w.Bytes(), nil
}

// cmdEventSequenceComplete implements TPM2_EventSequenceComplete (Part 3 §17.9).
// A rejected completion must be retryable. Finish all validation before
// feeding the last block into the running hashes, then extend and release.
func cmdEventSequenceComplete(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	pcr := c.handles[0]
	if pcr != tpm2.TPMRHNull && pcr > pcrCount-1 {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	buffer, err := sequenceB2(c.p, maxSequenceBuffer, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	obj, seq, err := s.sequenceAt(c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	if !seq.event {
		return nil, nil, wire.HandleError(tpm2.TPMRCMode, 2)
	}
	if err := checkExtendLocality(pcr); err != nil {
		return nil, nil, err
	}

	var w wire.Writer
	w.U32(uint32(len(seq.banks)))
	digests := make([]tpm2.TPMTHA, 0, len(seq.banks))
	for i := range seq.banks {
		b := &seq.banks[i]
		b.state.Write(buffer)
		digest := b.state.Sum(nil)
		w.U16(uint16(b.alg))
		w.Raw(digest)
		digests = append(digests, tpm2.TPMTHA{HashAlg: b.alg, Digest: digest})
	}
	s.extendPCRs(pcr, digests)
	s.flushSequence(obj)
	return nil, w.Bytes(), nil
}
