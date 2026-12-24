package wire

import (
	"bytes"
	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// ReadPublicHeader reads through authPolicy for unions decoded outside go-tpm.
func ReadPublicHeader(r *Reader, algorithm tpm2.TPMAlgID) (tpm2.TPMTPublic, error) {
	raw := r.Rest()
	if len(raw) < 8 {
		return tpm2.TPMTPublic{}, tpm2.TPMRCSize
	}

	if tpm2.TPMAlgID(r.U16()) != algorithm {
		return tpm2.TPMTPublic{}, tpm2.TPMRCType
	}
	p := tpm2.TPMTPublic{Type: algorithm, NameAlg: tpm2.TPMAlgID(r.U16())}
	size := tpmalg.DigestSize(p.NameAlg)
	if size == 0 {
		return tpm2.TPMTPublic{}, tpm2.TPMRCHash
	}
	// TPMA_OBJECT, Part 2 Table 37. The go-tpm bitfield preserves reserved bits.
	const reserved = 0xfff0f009
	if binary.BigEndian.Uint32(raw[4:8])&reserved != 0 {
		return tpm2.TPMTPublic{}, tpm2.TPMRCReservedBits
	}
	attrs, err := tpm2.Unmarshal[tpm2.TPMAObject](r.Take(4))
	if err != nil {
		return tpm2.TPMTPublic{}, tpm2.TPMRCSize
	}
	p.ObjectAttributes = *attrs
	p.AuthPolicy.Buffer = bytes.Clone(r.TPM2B())
	if len(p.AuthPolicy.Buffer) != 0 && len(p.AuthPolicy.Buffer) != size {
		return tpm2.TPMTPublic{}, tpm2.TPMRCSize
	}
	if r.Err() != nil {
		return tpm2.TPMTPublic{}, tpm2.TPMRCSize
	}
	return p, nil
}
