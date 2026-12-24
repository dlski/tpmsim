// Package mldsa65 supplies TPM Library v185 public areas and attestation
// signatures for pure ML-DSA-65. The TPM uses an empty signature context.
package mldsa65

import (
	"bytes"
	"crypto/mldsa"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

const (
	Algorithm    tpm2.TPMAlgID = 0x00a1
	ParameterSet               = wire.MLDSA65
)

// Public holds a TPMT_PUBLIC with the ML-DSA-65 selector and external Mu disabled.
type Public struct {
	NameAlg          tpm2.TPMAlgID
	ObjectAttributes tpm2.TPMAObject
	AuthPolicy       []byte
	Unique           []byte
}

// Template returns a restricted signing template for TPM attestations.
func Template() Public {
	return Public{NameAlg: tpm2.TPMAlgSHA384, ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, Restricted: true, SignEncrypt: true,
	}}
}

// TPM2B returns an owned encoding for use with go-tpm commands.
func (p Public) TPM2B() tpm2.TPM2BPublic {
	var w wire.Writer
	w.U16(uint16(Algorithm))
	w.U16(uint16(p.NameAlg))
	w.Raw(tpm2.Marshal(p.ObjectAttributes))
	w.TPM2B(p.AuthPolicy)
	w.U16(ParameterSet)
	w.U8(0) // allowExternalMu
	w.TPM2B(p.Unique)
	return tpm2.BytesAs2B[tpm2.TPMTPublic](w.Bytes())
}

// Parse decodes a template or completed public area. It does not establish trust in the key.
func Parse(area tpm2.TPM2BPublic) (Public, error) {
	raw := area.Bytes()
	r := wire.NewReader(raw)
	h, err := wire.ReadPublicHeader(r, Algorithm)
	if err != nil {
		return Public{}, err
	}
	rc := wire.ReadMLDSAParameters(r)
	if r.Err() != nil {
		return Public{}, tpm2.TPMRCSize
	}
	if rc != 0 {
		return Public{}, rc
	}
	p := Public{NameAlg: h.NameAlg, ObjectAttributes: h.ObjectAttributes, AuthPolicy: h.AuthPolicy.Buffer, Unique: bytes.Clone(r.TPM2B())}
	if r.Err() != nil || r.Remaining() != 0 || len(p.Unique) > mldsa.MLDSA65().PublicKeySize() {
		return Public{}, tpm2.TPMRCSize
	}
	packed := p.TPM2B()
	if !bytes.Equal(raw, packed.Bytes()) {
		return Public{}, tpm2.TPMRCValue
	}
	return p, nil
}

// Verify checks the signature over the exact TPMS_ATTEST bytes. The caller
// must also check the signer, challenge and attested claims.
func (p Public) Verify(statement, signature []byte) error {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), p.Unique)
	if err != nil {
		return err
	}
	return mldsa.Verify(pk, statement, signature, nil)
}
