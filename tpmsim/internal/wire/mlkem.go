package wire

import "github.com/google/go-tpm/tpm2"

const MLKEM768 uint16 = 2

// ReadMLKEMParameters reads TPMS_MLKEM_PARMS (Part 2, Table 232).
func ReadMLKEMParameters(r *Reader) (uint16, tpm2.TPMRC) {
	var bits uint16
	switch tpm2.TPMAlgID(r.U16()) {
	case tpm2.TPMAlgNull:
	case tpm2.TPMAlgAES:
		bits = r.U16()
		if bits != 128 && bits != 256 {
			return 0, tpm2.TPMRCKeySize
		}
		if tpm2.TPMAlgID(r.U16()) != tpm2.TPMAlgCFB {
			return 0, tpm2.TPMRCMode
		}
	default:
		return 0, tpm2.TPMRCSymmetric
	}
	if r.U16() != MLKEM768 {
		return 0, tpm2.TPMRCValue
	}
	return bits, 0
}
