// Package mlkem768 supplies TPM Library v185 wire types missing from go-tpm v0.9.8.
// Use Public.TPM2B and Parse with go-tpm commands that carry a TPM2B_PUBLIC.
package mlkem768

import (
	"bytes"
	"crypto"
	"crypto/mlkem"
	"crypto/x509"
	"errors"
	"io"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/ekcert"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

const (
	Algorithm     tpm2.TPMAlgID = 0x00a0
	ParameterSet                = wire.MLKEM768
	CCEncapsulate tpm2.TPMCC    = 0x1a7
	CCDecapsulate tpm2.TPMCC    = 0x1a8
)

// Public holds the fields of TPMT_PUBLIC for an ML-KEM-768 object.
// SymmetricBits is zero for NULL or the AES-CFB key size for storage keys.
type Public struct {
	NameAlg          tpm2.TPMAlgID
	ObjectAttributes tpm2.TPMAObject
	AuthPolicy       []byte
	SymmetricBits    uint16
	Unique           []byte
}

// Template returns an unrestricted, password-authorizable decryption key template.
func Template() Public {
	return Public{NameAlg: tpm2.TPMAlgSHA384, ObjectAttributes: tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, Decrypt: true,
	}}
}

// EKTemplate returns the H-27 storage template from EK Credential Profile 2.7,
// Tables 7, 8 and 13. Creating a primary does not enroll a certificate.
func EKTemplate() Public {
	p := Template()
	p.ObjectAttributes.Restricted = true
	p.ObjectAttributes.AdminWithPolicy = true
	p.SymmetricBits = 256
	p.AuthPolicy = []byte{
		0xb2, 0x6e, 0x7d, 0x28, 0xd1, 0x1a, 0x50, 0xbc, 0x53, 0xd8, 0x82, 0xbc,
		0xf5, 0xfd, 0x3a, 0x1a, 0x07, 0x41, 0x48, 0xbb, 0x35, 0xd3, 0xb4, 0xe4,
		0xcb, 0x1c, 0x0a, 0xd9, 0xbd, 0xe4, 0x19, 0xca, 0xcb, 0x47, 0xba, 0x09,
		0x69, 0x96, 0x46, 0x15, 0x0f, 0x9f, 0xc0, 0x00, 0xf3, 0xf8, 0x0e, 0x12,
	}
	return p
}

// TPM2B returns an owned wire encoding. Read it with Parse, since
// TPM2BPublic.Contents requires support for the ML-KEM public union.
func (p Public) TPM2B() tpm2.TPM2BPublic {
	var w wire.Writer
	w.U16(uint16(Algorithm))
	w.U16(uint16(p.NameAlg))
	w.Raw(tpm2.Marshal(p.ObjectAttributes))
	w.TPM2B(p.AuthPolicy)
	if p.SymmetricBits == 0 {
		w.U16(uint16(tpm2.TPMAlgNull))
	} else {
		w.U16(uint16(tpm2.TPMAlgAES))
		w.U16(p.SymmetricBits)
		w.U16(uint16(tpm2.TPMAlgCFB))
	}
	w.U16(ParameterSet)
	w.TPM2B(p.Unique)
	return tpm2.BytesAs2B[tpm2.TPMTPublic](w.Bytes())
}

// Parse decodes an owned template or public area, including its type-specific
// parameters. Key use and authorization checks belong to the operation.
func Parse(area tpm2.TPM2BPublic) (Public, error) {
	raw := area.Bytes()
	r := wire.NewReader(raw)
	h, err := wire.ReadPublicHeader(r, Algorithm)
	if err != nil {
		return Public{}, err
	}
	p := Public{NameAlg: h.NameAlg, ObjectAttributes: h.ObjectAttributes, AuthPolicy: h.AuthPolicy.Buffer}
	bits, rc := wire.ReadMLKEMParameters(r)
	if r.Err() != nil {
		return Public{}, tpm2.TPMRCSize
	}
	if rc != 0 {
		return Public{}, rc
	}
	p.SymmetricBits = bits
	p.Unique = bytes.Clone(r.TPM2B())
	if r.Err() != nil || r.Remaining() != 0 || len(p.Unique) > mlkem.EncapsulationKeySize768 {
		return Public{}, tpm2.TPMRCSize
	}
	packed := p.TPM2B()
	if !bytes.Equal(raw, packed.Bytes()) {
		return Public{}, tpm2.TPMRCValue
	}
	return p, nil
}

// MatchesCertificate compares the public key and RFC 9935 algorithm
// identifier. The caller must separately establish trust in the certificate.
func (p Public) MatchesCertificate(cert *x509.Certificate) bool {
	k, err := mlkem.NewEncapsulationKey768(p.Unique)
	return err == nil && cert != nil && ekcert.MatchesKEM(cert, k)
}

// LabeledKey adapts a restricted public key for tpm2.CreateCredential and
// tpm2.CreateEncryptedSalt. Encapsulation uses crypto/mlkem's own randomness.
func (p Public) LabeledKey() (tpm2.LabeledEncapsulationKey, error) {
	a := p.ObjectAttributes
	h, ok := tpmalg.CryptoHash(p.NameAlg)
	if !ok || !a.Restricted || !a.Decrypt || a.SignEncrypt || (p.SymmetricBits != 128 && p.SymmetricBits != 256) {
		return nil, errors.New("mlkem768: expected a restricted storage key")
	}
	k, err := mlkem.NewEncapsulationKey768(p.Unique)
	if err != nil {
		return nil, err
	}
	return &labeledKey{k, p.NameAlg, h, p.SymmetricBits}, nil
}

type labeledKey struct {
	key  *mlkem.EncapsulationKey768
	name tpm2.TPMAlgID
	hash crypto.Hash
	bits uint16
}

func (k *labeledKey) NameAlg() tpm2.TPMAlgID { return k.name }

func (k *labeledKey) SymmetricParameters() *tpm2.TPMTSymDefObject {
	return &tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgAES,
		KeyBits: tpm2.NewTPMUSymKeyBits(tpm2.TPMAlgAES, tpm2.TPMKeyBits(k.bits)),
		Mode:    tpm2.NewTPMUSymMode(tpm2.TPMAlgAES, tpm2.TPMAlgCFB)}
}

func (k *labeledKey) Encapsulate(_ io.Reader, label string) ([]byte, []byte, error) {
	secret, ct := k.key.Encapsulate()
	return tpm2.KDFa(k.hash, secret, label, ct, k.key.Bytes(), k.hash.Size()*8), ct, nil
}
