package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// qualifiedName computes an object's Qualified Name:
//
//	QN = nameAlg || H_nameAlg(parentQN || Name)
//
// parentQN is the parent object's Qualified Name, or the four-byte hierarchy
// handle when the object is a primary. Name is the object's ordinary Name.
func qualifiedName(nameAlg tpm2.TPMAlgID, parentQN, name []byte) ([]byte, error) {
	h, ok := tpmalg.LookupHash(nameAlg)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported qualified name hash algorithm %d", nameAlg)
	}
	data := make([]byte, 0, len(parentQN)+len(name))
	data = append(data, parentQN...)
	data = append(data, name...)
	digest := h.Digest(data)
	out := make([]byte, 2+len(digest))
	binary.BigEndian.PutUint16(out[:2], uint16(nameAlg))
	copy(out[2:], digest)
	return out, nil
}
