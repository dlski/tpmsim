package tpmsim

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/x509"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// RSA, ECC and ML-KEM child private areas are simulator-local authenticated
// envelopes, not TPM2B_PRIVATE wire format. The wrapping key is derived from
// the hierarchy seed (device identity), and the authenticated context binds the
// hierarchy handle, the parent Qualified Name (parent Name in the enrollment
// profile) and the child public area.
const (
	privateEnvelopeMagic  = "TSIMENV1"
	legacyPrivateMagic    = "TSIMPRIV"
	privateContextDomain  = "tpmsim/private-context/v1"
	privateEnvelopeDomain = "tpmsim/private-area/v1"
)

// privateAreaAEAD returns the AEAD and additional authenticated data for one
// child private area under parent and pub.
func (s *TPM) privateAreaAEAD(parent *object, pub *tpm2.TPMTPublic) (cipher.AEAD, []byte, error) {
	if pub == nil {
		return nil, nil, errors.New("tpmsim: missing private-area binding")
	}
	return s.areaAEAD(parent, tpm2.Marshal(*pub))
}

func (s *TPM) areaAEAD(parent *object, pubArea []byte) (cipher.AEAD, []byte, error) {
	if parent == nil || len(pubArea) == 0 {
		return nil, nil, errors.New("tpmsim: missing private-area binding")
	}
	seed, ok := s.hierarchySeed(parent.Hierarchy)
	if !ok || len(seed) == 0 {
		return nil, nil, errors.New("tpmsim: private area has no hierarchy seed")
	}
	parentBinding := parent.Name
	if s.profile.platform {
		parentBinding = parent.QualifiedName
	}
	if len(parentBinding) == 0 {
		return nil, nil, errors.New("tpmsim: parent has no private-area binding")
	}

	var context wire.Writer
	context.Raw([]byte(privateContextDomain))
	context.U32(uint32(parent.Hierarchy))
	context.U32(uint32(len(parentBinding)))
	context.Raw(parentBinding)
	context.U32(uint32(len(pubArea)))
	context.Raw(pubArea)

	ctx := context.Bytes()

	salt := sha256.Sum256(ctx)
	key, err := hkdf.Key(sha256.New, seed, salt[:], privateEnvelopeDomain, 32)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	aad := make([]byte, 0, len(privateEnvelopeMagic)+len(ctx))
	aad = append(aad, privateEnvelopeMagic...)
	aad = append(aad, ctx...)
	return aead, aad, nil
}

// encodePrivate wraps the ordinary child private material for parent and pub.
func (s *TPM) encodePrivate(pub *tpm2.TPMTPublic, priv crypto.Signer, auth, data []byte, parent *object) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return s.wrapKey(parent, tpm2.Marshal(*pub), der, auth, data)
}

func (s *TPM) wrapKey(parent *object, area, der, auth, data []byte) ([]byte, error) {
	aead, aad, err := s.areaAEAD(parent, area)
	if err != nil {
		return nil, err
	}
	var payload wire.Writer
	for _, field := range [][]byte{der, auth, data} {
		payload.U32(uint32(len(field)))
		payload.Raw(field)
	}
	body, err := s.sealPrivateArea(aead, payload.Bytes(), aad)
	if err != nil {
		return nil, err
	}
	return append([]byte(privateEnvelopeMagic), body...), nil
}

// decodePrivate opens a wrapped envelope, or the old cleartext codec only in
// the enrollment profile. The magic selects one codec strictly: a malformed
// wrapped blob never falls back to the legacy parser, and the platform profile
// refuses legacy cleartext outright.
func (s *TPM) decodePrivate(blob []byte, pub *tpm2.TPMTPublic, parent *object) (crypto.Signer, []byte, []byte, error) {
	if pub == nil || parent == nil {
		return nil, nil, nil, errors.New("tpmsim: missing private-area binding")
	}
	if len(blob) >= len(privateEnvelopeMagic) && string(blob[:len(privateEnvelopeMagic)]) == privateEnvelopeMagic {
		return s.decodeWrappedPrivate(blob[len(privateEnvelopeMagic):], pub, parent)
	}
	if len(blob) >= len(legacyPrivateMagic) && string(blob[:len(legacyPrivateMagic)]) == legacyPrivateMagic {
		if s.profile.platform {
			return nil, nil, nil, errors.New("tpmsim: legacy cleartext private area refused in platform profile")
		}
		return decodeLegacyPrivate(blob[len(legacyPrivateMagic):], pub, parent)
	}
	return nil, nil, nil, errors.New("bad private area")
}

func (s *TPM) decodeWrappedPrivate(body []byte, pub *tpm2.TPMTPublic, parent *object) (crypto.Signer, []byte, []byte, error) {
	der, auth, data, err := s.unwrapKey(parent, tpm2.Marshal(*pub), body)
	if err != nil {
		return nil, nil, nil, err
	}
	signer, err := privateSigner(der, pub)
	if err != nil {
		return nil, nil, nil, err
	}
	return signer, auth, data, nil
}

func (s *TPM) unwrapKey(parent *object, area, body []byte) ([]byte, []byte, []byte, error) {
	aead, aad, err := s.areaAEAD(parent, area)
	if err != nil {
		return nil, nil, nil, err
	}

	n := aead.NonceSize()
	if len(body) < n+aead.Overhead() {
		return nil, nil, nil, errors.New("private area is truncated")
	}
	cleartext, err := aead.Open(nil, body[:n], body[n:], aad)
	if err != nil {
		return nil, nil, nil, errors.New("private area authentication failed")
	}
	r := wire.NewReader(cleartext)
	der := privateField(r)
	auth := privateField(r)
	data := privateField(r)
	if r.Err() != nil || r.Remaining() != 0 {
		return nil, nil, nil, errors.New("malformed private area payload")
	}
	return der, auth, data, nil
}

// decodeLegacyPrivate is the original enrollment-profile cleartext codec. It
// carries PKCS#8 key material and authorization values in the clear, so the
// platform profile refuses it and new blobs never use it.
func decodeLegacyPrivate(body []byte, pub *tpm2.TPMTPublic, parent *object) (crypto.Signer, []byte, []byte, error) {
	r := wire.NewReader(body)
	der := privateField(r)
	auth := privateField(r)
	data := privateField(r)
	parentName := privateField(r)
	stored := privateField(r)
	if r.Err() != nil || r.Remaining() != 0 {
		return nil, nil, nil, errors.New("bad private area")
	}
	if !bytes.Equal(stored, tpm2.Marshal(*pub)) {
		return nil, nil, nil, errors.New("private area does not match public area")
	}
	if len(parentName) != 0 && !bytes.Equal(parentName, parent.Name) {
		return nil, nil, nil, errors.New("private area was made for a different parent")
	}
	signer, err := privateSigner(der, pub)
	if err != nil {
		return nil, nil, nil, err
	}
	return signer, auth, data, nil
}

func privateField(r *wire.Reader) []byte {
	n := r.U32()
	if r.Err() != nil {
		return nil
	}
	if uint64(n) > uint64(r.Remaining()) {
		r.Fail()
		return nil
	}
	return append([]byte(nil), r.Take(int(n))...)
}

func privateSigner(der []byte, pub *tpm2.TPMTPublic) (crypto.Signer, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("private area is not a signer")
	}
	want, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, err
	}
	if !imageKeyEqual(want, signer.Public()) {
		return nil, errors.New("private key does not match public area")
	}
	return signer, nil
}
