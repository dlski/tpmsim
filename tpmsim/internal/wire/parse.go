package wire

import (
	"bytes"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// PCRSelectMin is TPM_PT_PCR_SELECT_MIN: the shortest PCR selection mask.
const PCRSelectMin = 3

// MaxDigestSize is sizeof(TPMU_HA), the wire limit for TPM2B_DIGEST
// and its TPM2B_AUTH and TPM2B_NONCE aliases.
const MaxDigestSize = 64

// ReadAuthValue decodes a new credential. Bound the complete field before
// removing padding. The caller checks the entity's Name algorithm separately.
// Session HMACs and nonces must keep their exact transmitted bytes.
func ReadAuthValue(r *Reader, param int) ([]byte, error) {
	raw := r.TPM2B()
	if r.Err() != nil {
		return nil, r.Err()
	}
	if len(raw) > MaxDigestSize {
		return nil, ParamError(tpm2.TPMRCSize, param)
	}
	return bytes.Clone(bytes.TrimRight(raw, "\x00")), nil
}

// ParseSensitiveCreate reads a TPM2B_SENSITIVE_CREATE.
func ParseSensitiveCreate(r *Reader) (auth, data []byte, err error) {
	n := int(r.U16())
	if r.err != nil {
		return nil, nil, r.err
	}
	b := r.Take(n)
	if r.err != nil {
		return nil, nil, r.err
	}
	sr := NewReader(b)
	auth, err = ReadAuthValue(sr, 1)
	if err != nil {
		return nil, nil, err
	}
	data = append([]byte(nil), sr.TPM2B()...)
	if sr.err != nil {
		return nil, nil, sr.err
	}
	return auth, data, nil
}

// ParsePCRSelection reads a TPML_PCR_SELECTION at the one-based command parameter position.
func ParsePCRSelection(r *Reader, position int) (tpm2.TPMLPCRSelection, error) {
	var out tpm2.TPMLPCRSelection
	n := int(r.U32())
	if r.err != nil {
		return out, r.err
	}
	if n > 16 {
		return out, ParamError(tpm2.TPMRCValue, position)
	}
	for i := 0; i < n; i++ {
		var sel tpm2.TPMSPCRSelection
		sel.Hash = tpm2.TPMAlgID(r.U16())
		sz := int(r.U8())
		if r.err != nil {
			return out, r.err
		}
		if sz < PCRSelectMin {
			return out, ParamError(tpm2.TPMRCValue, position)
		}
		sel.PCRSelect = append([]byte(nil), r.Take(sz)...)
		out.PCRSelections = append(out.PCRSelections, sel)
	}
	if r.err != nil {
		return out, r.err
	}
	return out, nil
}

// ParseNVPublic reads a TPM2B_NV_PUBLIC.
func ParseNVPublic(r *Reader) (*tpm2.TPMSNVPublic, error) {
	n := int(r.U16())
	if r.err != nil {
		return nil, r.err
	}
	b := r.Take(n)
	if r.err != nil {
		return nil, r.err
	}
	p, err := tpm2.Unmarshal[tpm2.TPMSNVPublic](b)
	if err != nil || len(tpm2.Marshal(*p)) != len(b) {
		return nil, ParamError(tpm2.TPMRCValue, 2)
	}
	return p, nil
}

// ParseSymDef reads a TPMT_SYM_DEF and returns its algorithm, key bits and
// mode. A NULL algorithm has no keyBits or mode on the wire.
func ParseSymDef(r *Reader) (alg tpm2.TPMAlgID, keyBits uint16, mode tpm2.TPMAlgID, err error) {
	alg = tpm2.TPMAlgID(r.U16())
	if r.err != nil {
		return 0, 0, 0, r.err
	}
	if alg == tpm2.TPMAlgNull {
		return alg, 0, 0, nil
	}
	keyBits = r.U16()
	mode = tpm2.TPMAlgID(r.U16())
	if r.err != nil {
		return 0, 0, 0, r.err
	}
	return alg, keyBits, mode, nil
}

// ParseDigestValues reads a TPML_DIGEST_VALUES.
func ParseDigestValues(r *Reader) ([]tpm2.TPMTHA, error) {
	n := int(r.U32())
	if r.err != nil {
		return nil, r.err
	}
	if n > 16 {
		return nil, ParamError(tpm2.TPMRCValue, 1)
	}
	out := make([]tpm2.TPMTHA, 0, n)
	for i := 0; i < n; i++ {
		alg := tpm2.TPMAlgID(r.U16())
		size := tpmalg.DigestSize(alg)
		if size == 0 {
			return nil, ParamError(tpm2.TPMRCHash, 1)
		}
		d := append([]byte(nil), r.Take(size)...)
		out = append(out, tpm2.TPMTHA{HashAlg: alg, Digest: d})
	}
	if r.err != nil {
		return nil, r.err
	}
	return out, nil
}
