package tpmsim

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"io"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// A sealed child holds application data, never a signing key. The only
// supported keyed-hash scheme for these objects is TPM_ALG_NULL.
func checkSealedPublic(parent *object, pub *tpm2.TPMTPublic) error {
	if !parent.Public.ObjectAttributes.Restricted || !parent.Public.ObjectAttributes.Decrypt {
		return wire.HandleError(tpm2.TPMRCType, 1)
	}
	return checkKeyedTemplate(pub)
}

// The two keyed-hash object types share a storage format. Their permitted
// uses remain disjoint even after a load or an auth change.
func checkKeyedTemplate(pub *tpm2.TPMTPublic) error {
	if isHMACPublic(pub) {
		return checkHMACTemplate(pub)
	}
	return checkSealedTemplate(pub)
}

func checkSealedTemplate(pub *tpm2.TPMTPublic) error {
	a := pub.ObjectAttributes
	if a.Restricted || a.Decrypt || a.SignEncrypt || a.SensitiveDataOrigin || !a.FixedParent || !a.FixedTPM {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	p, err := pub.Parameters.KeyedHashDetail()
	if err != nil || p.Scheme.Scheme != tpm2.TPMAlgNull {
		return wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	size := tpmalg.DigestSize(pub.NameAlg)
	if size == 0 {
		return wire.ParamError(tpm2.TPMRCHash, 2)
	}
	if len(pub.AuthPolicy.Buffer) != 0 && len(pub.AuthPolicy.Buffer) != size {
		return wire.ParamError(tpm2.TPMRCSize, 2)
	}
	if !a.UserWithAuth && len(pub.AuthPolicy.Buffer) == 0 {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	return nil
}

// The simulator's private envelope stays local. A saved state contains
// hierarchy seeds and must be protected just like the unsealed secret.
// A parent-qualified key and authenticated public area bind the envelope
// to this device, parent and policy across restarts.
func (s *TPM) sealCipher(parent *object) (cipher.AEAD, error) {
	seed, ok := s.hierarchySeed(parent.Hierarchy)
	if !ok || len(parent.QualifiedName) == 0 {
		return nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	key, err := hkdf.Key(sha256.New, seed, parent.QualifiedName, "tpmsim/sealed/v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (s *TPM) seal(parent *object, pub *tpm2.TPMTPublic, auth, data []byte) ([]byte, error) {
	if err := checkSealedPublic(parent, pub); err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > 128 {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	salt := make([]byte, tpmalg.DigestSize(pub.NameAlg))
	if _, err := io.ReadFull(s.cfg.rand, salt); err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: sealing entropy: %v", err)
	}
	unique := tpmalg.Digest(pub.NameAlg, concat(salt, data))
	pub.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BDigest{Buffer: unique})
	return s.wrapSealed(parent, pub, auth, data)
}

// wrapSealed preserves the public identity. Changing an authValue only
// needs a fresh authenticated envelope over the same public area.
func (s *TPM) wrapSealed(parent *object, pub *tpm2.TPMTPublic, auth, data []byte) ([]byte, error) {
	aead, err := s.sealCipher(parent)
	if err != nil {
		return nil, err
	}
	var payload wire.Writer
	payload.TPM2B(auth)
	payload.TPM2B(data)
	return s.sealPrivateArea(aead, payload.Bytes(), tpm2.Marshal(*pub))
}

// sealPrivateArea draws one fresh nonce per envelope, including auth changes.
// WithRand replaces crypto/rand.Reader only for controlled test fixtures.
func (s *TPM) sealPrivateArea(aead cipher.AEAD, plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(s.cfg.rand, nonce); err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: envelope nonce: %v", err)
	}
	return aead.Seal(nonce, nonce, plaintext, aad), nil
}

func (s *TPM) loadSealed(parent *object, pub *tpm2.TPMTPublic, blob []byte) ([]byte, []byte, error) {
	if err := checkSealedPublic(parent, pub); err != nil {
		return nil, nil, err
	}
	aead, err := s.sealCipher(parent)
	if err != nil {
		return nil, nil, err
	}

	n := aead.NonceSize()
	if len(blob) < n+aead.Overhead() {
		return nil, nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	cleartext, err := aead.Open(nil, blob[:n], blob[n:], tpm2.Marshal(*pub))
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	r := wire.NewReader(cleartext)
	auth, data := r.TPM2B(), r.TPM2B()
	if r.Err() != nil || r.Remaining() != 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	return auth, data, nil
}

// cmdUnseal implements TPM2_Unseal (Part 3 §12.7).
// Release the sealed data only after validating the object and authorization.
func cmdUnseal(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if len(c.params) != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: unexpected Unseal parameters")
	}
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if obj.Public.Type != tpm2.TPMAlgKeyedHash || obj.sealed == nil || isHMACPublic(obj.Public) {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	var w wire.Writer
	w.TPM2B(obj.sealed)
	return nil, w.Bytes(), nil
}
