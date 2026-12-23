package tpmsim

import (
	"encoding"
	"encoding/gob"
	"errors"
	"hash"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// The sequence marker (Part 2, Table 58) covers hash, HMAC and event sequences. Save only
// the running states and ticket decision. Size is independent of input length.
type sequenceContext struct {
	Auth                   []byte
	FirstBlock, TicketSafe bool
	Alg                    tpm2.TPMAlgID
	Inner, Outer           []byte
	Banks                  []bankContext
}

type bankContext struct {
	Alg   tpm2.TPMAlgID
	State []byte
}

func saveSequence(seq *sequenceState, auth []byte) (sequenceContext, error) {
	img := sequenceContext{Alg: seq.alg, Auth: auth, FirstBlock: seq.firstBlock, TicketSafe: seq.ticketSafe}
	if seq.event {
		for _, bank := range seq.banks {
			state, err := saveHash(bank.state)
			if err != nil {
				return sequenceContext{}, err
			}
			img.Banks = append(img.Banks, bankContext{Alg: bank.alg, State: state})
		}
		return img, nil
	}
	inner, err := saveHash(seq.state)
	if err != nil {
		return sequenceContext{}, err
	}
	img.Inner = inner
	if seq.outer != nil {
		img.Outer, err = saveHash(seq.outer)
	}
	return img, err
}

func loadSequence(dec *gob.Decoder) (*object, error) {
	var img sequenceContext
	if err := dec.Decode(&img); err != nil {
		return nil, err
	}
	seq := &sequenceState{alg: img.Alg, event: img.Alg == tpm2.TPMAlgNull, firstBlock: img.FirstBlock, ticketSafe: img.TicketSafe}
	if seq.event {
		for _, bank := range img.Banks {
			state, err := loadHash(bank.Alg, bank.State)
			if err != nil {
				return nil, err
			}
			seq.banks = append(seq.banks, sequenceBank{alg: bank.Alg, state: state})
		}
	} else {
		var err error
		seq.state, err = loadHash(img.Alg, img.Inner)
		if err != nil {
			return nil, err
		}
		if len(img.Outer) != 0 {
			seq.outer, err = loadHash(img.Alg, img.Outer)
			if err != nil {
				return nil, err
			}
		}
	}
	return &object{Hierarchy: tpm2.TPMRHNull, Auth: img.Auth, sequence: seq}, nil
}

func saveHash(h hash.Hash) ([]byte, error) {
	m, ok := h.(encoding.BinaryMarshaler)
	if !ok {
		return nil, errors.New("tpmsim: hash state cannot be saved")
	}
	return m.MarshalBinary()
}

func loadHash(alg tpm2.TPMAlgID, data []byte) (hash.Hash, error) {
	h, ok := tpmalg.LookupHash(alg)
	if !ok {
		return nil, errors.New("tpmsim: unrecognized saved hash algorithm")
	}
	state := h.New()
	m, ok := state.(encoding.BinaryUnmarshaler)
	if !ok {
		return nil, errors.New("tpmsim: hash state cannot be restored")
	}
	if err := m.UnmarshalBinary(data); err != nil {
		return nil, err
	}
	return state, nil
}
