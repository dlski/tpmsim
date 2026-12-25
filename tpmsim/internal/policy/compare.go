// Package policy evaluates TPM_EO operands without access to a device or session.
package policy

import (
	"encoding/binary"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// ValidOperation reports whether op is one of the defined TPM_EO comparisons.
func ValidOperation(op tpm2.TPMEO) bool {
	switch op {
	case tpm2.TPMEOEq, tpm2.TPMEONeq,
		tpm2.TPMEOSignedGT, tpm2.TPMEOUnsignedGT,
		tpm2.TPMEOSignedLT, tpm2.TPMEOUnsignedLT,
		tpm2.TPMEOSignedGE, tpm2.TPMEOUnsignedGE,
		tpm2.TPMEOSignedLE, tpm2.TPMEOUnsignedLE,
		tpm2.TPMEOBitSet, tpm2.TPMEOBitClear:
		return true
	}
	return false
}

// unsignedCompareB compares lengths before bytes. Leading zeros affect the
// result.
func unsignedCompareB(a, b []byte) int {
	if len(a) > len(b) {
		return 1
	}
	if len(a) < len(b) {
		return -1
	}
	for i := range a {
		if a[i] != b[i] {
			if a[i] > b[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

// signedCompareB orders negative values before nonnegative ones and reverses
// the unsigned ordering when both are negative.
func signedCompareB(a, b []byte) int {
	signA, signB := 1, 1
	if len(a) > 0 && a[0]&0x80 != 0 {
		signA = 0
	}
	if len(b) > 0 && b[0]&0x80 != 0 {
		signB = 0
	}
	if signA != signB {
		return signA - signB
	}
	if signA == 1 {
		return unsignedCompareB(a, b)
	}
	return -unsignedCompareB(a, b)
}

// Compare evaluates A <operation> B for all TPM_EO byte comparisons.
// opA is the selected property, NV or time slice. opB is the supplied operand.
func Compare(operation tpm2.TPMEO, opA, opB []byte) bool {
	switch operation {
	case tpm2.TPMEOEq:
		return unsignedCompareB(opA, opB) == 0
	case tpm2.TPMEONeq:
		return unsignedCompareB(opA, opB) != 0
	case tpm2.TPMEOSignedGT:
		return signedCompareB(opA, opB) > 0
	case tpm2.TPMEOUnsignedGT:
		return unsignedCompareB(opA, opB) > 0
	case tpm2.TPMEOSignedLT:
		return signedCompareB(opA, opB) < 0
	case tpm2.TPMEOUnsignedLT:
		return unsignedCompareB(opA, opB) < 0
	case tpm2.TPMEOSignedGE:
		return signedCompareB(opA, opB) >= 0
	case tpm2.TPMEOUnsignedGE:
		return unsignedCompareB(opA, opB) >= 0
	case tpm2.TPMEOSignedLE:
		return signedCompareB(opA, opB) <= 0
	case tpm2.TPMEOUnsignedLE:
		return unsignedCompareB(opA, opB) <= 0
	case tpm2.TPMEOBitSet:
		if len(opA) != len(opB) {
			return false
		}
		for i := range opB {
			if opA[i]&opB[i] != opB[i] {
				return false
			}
		}
		return true
	case tpm2.TPMEOBitClear:
		if len(opA) != len(opB) {
			return false
		}
		for i := range opB {
			if opA[i]&opB[i] != 0 {
				return false
			}
		}
		return true
	}
	return false
}

// ArgumentDigest hashes operandB.buffer, offset and operation using the
// session hash. Omit the TPM2B length prefix.
func ArgumentDigest(alg tpm2.TPMAlgID, operandB []byte, offset uint16, operation tpm2.TPMEO) []byte {
	buf := make([]byte, 0, len(operandB)+6)
	buf = append(buf, operandB...)
	buf = binary.BigEndian.AppendUint16(buf, offset)
	buf = binary.BigEndian.AppendUint16(buf, uint16(operation))
	return tpmalg.Digest(alg, buf)
}
