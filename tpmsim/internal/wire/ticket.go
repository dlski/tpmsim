package wire

import "github.com/google/go-tpm/tpm2"

// Digest command and ticket selectors from Library Part 2, Tables 12 and 21.
const (
	CCVerifyDigestSignature tpm2.TPMCC = 0x1a5
	CCSignDigest            tpm2.TPMCC = 0x1a6
	STDigestVerified        tpm2.TPMST = 0x8027
)

// IsHierarchy checks the TPMI_RH_HIERARCHY values including TPM_RH_NULL.
// Whether the selected hierarchy is enabled depends on the running device.
func IsHierarchy(h tpm2.TPMHandle) bool {
	switch h {
	case tpm2.TPMRHOwner, tpm2.TPMRHPlatform, tpm2.TPMRHEndorsement, tpm2.TPMRHNull:
		return true
	}
	return false
}

// ShortNullTicket recognizes the end of a NULL digest ticket after its
// hierarchy. The ticket must be the last field. Only an empty TPM2B remains.
func (r *Reader) ShortNullTicket(hier tpm2.TPMHandle) bool {
	return hier == tpm2.TPMRHNull && r.Remaining() == 2 && r.Rest()[0] == 0 && r.Rest()[1] == 0
}
