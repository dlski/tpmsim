package mldsa65

import (
	"bytes"
	"crypto/mldsa"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/client"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Quote returns the original TPMS_ATTEST bytes and the raw ML-DSA-65
// signature. A nil session uses an empty password.
func Quote(t transport.TPM, key tpm2.NamedHandle, session tpm2.Session, challenge []byte, selection tpm2.TPMLPCRSelection) ([]byte, []byte, error) {
	if len(challenge) > 66 {
		return nil, nil, errors.New("mldsa65: challenge exceeds TPM2B_DATA")
	}
	if session == nil {
		session = tpm2.PasswordAuth(nil)
	}
	var params wire.Writer
	params.TPM2B(challenge)
	params.U16(uint16(Algorithm)) // TPMU_SIG_SCHEME is empty per v185 errata §2.3.
	params.Raw(tpm2.Marshal(selection))
	response, err := client.Single(t, tpm2.TPMCCQuote, key, session, params.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return ParseAttestation(response)
}

// NVCertify returns the signed TPMS_ATTEST bytes and raw signature for an NV
// range. Use size and offset zero for a digest of the entire index. Supply both
// sessions explicitly, using the signer session for any parameter protection.
// The reader is the NV read authority. Use the current index Name after writes.
func NVCertify(t transport.TPM, signer, reader tpm2.AuthHandle, index tpm2.NamedHandle, challenge []byte, size, offset uint16) ([]byte, []byte, error) {
	if len(challenge) > 66 {
		return nil, nil, errors.New("mldsa65: challenge exceeds TPM2B_DATA")
	}
	var params wire.Writer
	params.TPM2B(challenge)
	params.U16(uint16(Algorithm))
	params.U16(size)
	params.U16(offset)
	response, err := client.NVCertify(t, signer, reader, index, params.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return ParseAttestation(response)
}

// ParseAttestation splits the response parameters of a TPM attestation
// command into the signed statement and signature. It does not verify either.
func ParseAttestation(params []byte) ([]byte, []byte, error) {
	r := wire.NewReader(params)
	statement := r.TPM2B()
	alg := tpm2.TPMAlgID(r.U16())
	sig := r.TPM2B()
	if r.Err() != nil || r.Remaining() != 0 || len(statement) == 0 || alg != Algorithm || len(sig) != mldsa.MLDSA65().SignatureSize() {
		return nil, nil, errors.New("mldsa65: malformed attestation response")
	}
	return bytes.Clone(statement), bytes.Clone(sig), nil
}
