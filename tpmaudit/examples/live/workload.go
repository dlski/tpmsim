package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	"github.com/dlski/tpmsim/tpmaudit/internal/enrollment"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// runFlows makes a single pass on one device. The client and the verifier
// run in this process so the example needs no external services.
func runFlows(tr transport.TPM) error {
	selection := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x80, 0, 0}, // PCR 7
	}}}
	pcr, err := measureBoot(tr, selection)
	if err != nil {
		return fmt.Errorf("measured boot: %w", err)
	}
	ak, err := enroll(tr)
	if err != nil {
		return fmt.Errorf("device enrollment: %w", err)
	}
	if err := attest(tr, ak, selection, pcr); err != nil {
		return fmt.Errorf("attestation: %w", err)
	}
	return nil
}

// Model one firmware measurement. Keep the readback to compare with the
// later quote. A production verifier would also need a trusted reference.
func measureBoot(tr transport.TPM, selection tpm2.TPMLPCRSelection) ([]byte, error) {
	measurement := sha256.Sum256([]byte("example secure boot policy v1"))
	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.TPMHandle(7),
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256, Digest: measurement[:],
		}}},
	}).Execute(tr); err != nil {
		return nil, err
	}
	read, err := (tpm2.PCRRead{PCRSelectionIn: selection}).Execute(tr)
	if err != nil {
		return nil, err
	}
	if len(read.PCRValues.Digests) != 1 {
		return nil, errors.New("expected one PCR value")
	}
	return read.PCRValues.Digests[0].Buffer, nil
}

// The example knows the simulated endorsement key directly. Challenge the
// device to recover a fresh credential bound to the attestation key's Name.
func enroll(tr transport.TPM) (*tpm2.CreatePrimaryResponse, error) {
	ek, err := enrollment.CreatePrimary(tr, tpm2.RSAEKTemplate)
	if err != nil {
		return nil, err
	}
	ak, err := enrollment.CreatePrimary(tr, enrollment.AKTemplate())
	if err != nil {
		return nil, err
	}
	secret := make([]byte, 32)
	rand.Read(secret)
	if err := enrollment.Activate(tr, ek, ak, secret); err != nil {
		return nil, err
	}
	return ak, nil
}

func attest(tr transport.TPM, ak *tpm2.CreatePrimaryResponse, selection tpm2.TPMLPCRSelection, pcr []byte) error {
	nonce := make([]byte, 32)
	rand.Read(nonce)
	response, err := (tpm2.Quote{
		SignHandle:     tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect:      selection,
	}).Execute(tr)
	if err != nil {
		return err
	}
	public, err := ak.OutPublic.Contents()
	if err != nil {
		return err
	}
	key, err := tpm2.Pub(*public)
	if err != nil {
		return err
	}
	ecc, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("expected an ECC attestation key")
	}
	return verifyQuote(ecc, response, nonce, selection, pcr)
}

func verifyQuote(key *ecdsa.PublicKey, response *tpm2.QuoteResponse, nonce []byte, selection tpm2.TPMLPCRSelection, pcr []byte) error {
	sig, err := response.Signature.Signature.ECDSA()
	if err != nil {
		return err
	}
	// The signature covers TPMS_ATTEST, excluding its two-byte size prefix.
	signed := response.Quoted.Bytes()
	digest := sha256.Sum256(signed)
	r := new(big.Int).SetBytes(sig.SignatureR.Buffer)
	s := new(big.Int).SetBytes(sig.SignatureS.Buffer)
	if sig.Hash != tpm2.TPMAlgSHA256 || !ecdsa.Verify(key, digest[:], r, s) {
		return errors.New("invalid quote signature")
	}
	statement, err := response.Quoted.Contents()
	if err != nil {
		return err
	}
	if statement.Magic != tpm2.TPMGeneratedValue || statement.Type != tpm2.TPMSTAttestQuote || !bytes.Equal(statement.ExtraData.Buffer, nonce) {
		return errors.New("unexpected quote header or challenge")
	}
	quote, err := statement.Attested.Quote()
	if err != nil {
		return err
	}
	expected := sha256.Sum256(pcr)
	if !bytes.Equal(tpm2.Marshal(quote.PCRSelect), tpm2.Marshal(selection)) || !bytes.Equal(quote.PCRDigest.Buffer, expected[:]) {
		return errors.New("quote does not match the PCR 7 readback")
	}
	return nil
}
