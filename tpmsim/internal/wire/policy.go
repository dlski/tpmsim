package wire

import "github.com/google/go-tpm/tpm2"

// Command codes from Part 2, Table 12.
const (
	CCPolicyCapability tpm2.TPMCC = 0x19b
	CCPolicyParameters tpm2.TPMCC = 0x19c
)
