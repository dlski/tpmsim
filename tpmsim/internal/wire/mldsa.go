package wire

import "github.com/google/go-tpm/tpm2"

const (
	MLDSA65 uint16     = 2
	RCExtMu tpm2.TPMRC = 0xab
)

// ReadMLDSAParameters checks TPMS_MLDSA_PARMS (Part 2, Table 230).
func ReadMLDSAParameters(r *Reader) tpm2.TPMRC {
	if r.U16() != MLDSA65 {
		return tpm2.TPMRCValue
	}
	switch r.U8() {
	case 0:
		return 0
	case 1:
		return RCExtMu
	default:
		return tpm2.TPMRCValue
	}
}
