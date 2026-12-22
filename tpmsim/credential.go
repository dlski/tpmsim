package tpmsim

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"math/big"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// MakeCredential is the software side of TPM2_MakeCredential for an EK public
// area; it returns the TPM2B buffers without their size prefix.
func MakeCredential(ek *tpm2.TPMTPublic, name tpm2.TPM2BName, secret []byte, rng io.Reader) (idObject, encSecret []byte, err error) {
	if rng == nil {
		rng = rand.Reader
	}
	if ek == nil {
		return nil, nil, fmt.Errorf("%w: nil EK public area", ErrCredential)
	}
	if err := checkLowRangeEK(ek); err != nil {
		return nil, nil, err
	}
	if len(secret) > tpmalg.DigestSize(ek.NameAlg) {
		return nil, nil, fmt.Errorf("%w: secret is %d bytes, the EK name algorithm allows %d", ErrCredential, len(secret), tpmalg.DigestSize(ek.NameAlg))
	}
	pub, err := tpm2.ImportEncapsulationKey(ek)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	idObject, encSecret, err = tpm2.CreateCredential(rng, pub, name.Buffer, secret)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrCredential, err)
	}
	return idObject, encSecret, nil
}

// checkLowRangeEK reports whether an EK public area is one of the two
// low-range Credential Profile templates.
func checkLowRangeEK(ek *tpm2.TPMTPublic) error {
	if tpmalg.DigestSize(ek.NameAlg) == 0 {
		return fmt.Errorf("%w: unsupported EK name algorithm %d", ErrCredential, ek.NameAlg)
	}
	switch ek.Type {
	case tpm2.TPMAlgRSA:
		p, err := ek.Parameters.RSADetail()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCredential, err)
		}
		if p.KeyBits != 2048 || p.Symmetric.Algorithm != tpm2.TPMAlgAES ||
			p.Scheme.Scheme != tpm2.TPMAlgNull {
			return fmt.Errorf("%w: EK is not the RSA-2048 low-range template", ErrCredential)
		}
	case tpm2.TPMAlgECC:
		p, err := ek.Parameters.ECCDetail()
		if err != nil {
			return fmt.Errorf("%w: %v", ErrCredential, err)
		}
		if p.CurveID != tpm2.TPMECCNistP256 || p.Symmetric.Algorithm != tpm2.TPMAlgAES ||
			p.Scheme.Scheme != tpm2.TPMAlgNull {
			return fmt.Errorf("%w: EK is not the ECC P-256 low-range template", ErrCredential)
		}
	default:
		return fmt.Errorf("%w: unsupported EK key type %d", ErrCredential, ek.Type)
	}
	return nil
}

// cmdActivateCredential implements TPM2_ActivateCredential (Part 3 §12.5).
// Recover the credential bound to the activation object’s Name.
func cmdActivateCredential(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ak, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	ek, err := s.objectAt(c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	blob := append([]byte(nil), c.p.TPM2B()...)
	secret := append([]byte(nil), c.p.TPM2B()...)
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	recovered, err := recoverCredential(ek, ak.Name, blob, secret)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.TPM2B(recovered)
	return nil, w.Bytes(), nil
}

// maxECCKeyBytes is the reference's MAX_ECC_KEY_BYTES, the largest
// TPM2B_ECC_PARAMETER the unmarshal accepts.
const maxECCKeyBytes = 80

// recoverCredential performs the TPM side of TPM2_ActivateCredential. It
// follows the reference's order and response codes: the decrypt key's type
// and attributes are checked first (keyHandle), then the encrypted secret is
// decrypted (parameter 2), then the credential blob is unwrapped (parameter 1).
func recoverCredential(ek *object, akName, blob, secret []byte) ([]byte, error) {
	if err := checkDecryptKey(ek); err != nil {
		return nil, err
	}
	nameAlg := ek.Public.NameAlg
	hash, ok := tpmalg.CryptoHash(nameAlg)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported EK name algorithm")
	}

	seed, err := recoverSecret(ek, hash, secret, "IDENTITY")
	if err != nil {
		return nil, err
	}

	// Unwrap the credential: TPM2B_DIGEST integrity HMAC, then the
	// encrypted identity.
	br := wire.NewReader(blob)
	if br.Remaining() < 2 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	integritySize := int(br.U16())
	if integritySize > maxDigestSize {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if br.Remaining() < integritySize {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	integrityHMAC := br.Take(integritySize)
	encIdentity := br.Rest()

	// Verify the integrity HMAC over encIdentity ‖ akName.
	macKey := tpm2.KDFa(hash, seed, "INTEGRITY", nil, nil, hash.Size()*8)
	mac := hmac.New(hash.New, macKey)
	mac.Write(encIdentity)
	mac.Write(akName)
	if !hmac.Equal(mac.Sum(nil), integrityHMAC) {
		return nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}

	// Decrypt the identity.
	symKey := tpm2.KDFa(hash, seed, "STORAGE", akName, nil, 128)
	block, err := aes.NewCipher(symKey)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: %v", err)
	}
	plain := make([]byte, len(encIdentity))
	//lint:ignore SA1019 CFB with a zero IV is what the TPM 2.0 credential
	// protection scheme specifies; the integrity HMAC above is the
	// authentication for this construction.
	cipher.NewCFBDecrypter(block, make([]byte, block.BlockSize())).XORKeyStream(plain, encIdentity)
	pr := wire.NewReader(plain)
	if pr.Remaining() < 2 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	credentialSize := int(pr.U16())
	if credentialSize > maxDigestSize {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if pr.Remaining() < credentialSize {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	credential := append([]byte(nil), pr.Take(credentialSize)...)
	if pr.Remaining() != 0 {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	return credential, nil
}

// checkDecryptKey requires keyHandle to be an asymmetric, restricted
// decryption key; the reference answers TPM_RC_TYPE against handle 2
// otherwise, even when a signing key is loaded there.
func checkDecryptKey(ek *object) error {
	if (ek.Public.Type != tpm2.TPMAlgRSA && ek.Public.Type != tpm2.TPMAlgECC) ||
		!ek.Public.ObjectAttributes.Decrypt || !ek.Public.ObjectAttributes.Restricted {
		return wire.HandleError(tpm2.TPMRCType, 2)
	}
	return nil
}

const maxDigestSize = wire.MaxDigestSize

// recoverSecret unwraps a TPM secret under a decryption key. The label
// separates activation credentials (IDENTITY) from session salts (SECRET).
func recoverSecret(ek *object, hash crypto.Hash, secret []byte, label string) ([]byte, error) {
	switch key := ek.Priv.(type) {
	case *rsa.PrivateKey:
		if len(secret) != key.Size() {
			return nil, wire.ParamError(tpm2.TPMRCSize, 2)
		}
		if new(big.Int).SetBytes(secret).Cmp(key.N) >= 0 {
			return nil, wire.ParamError(tpm2.TPMRCSize, 2)
		}
		seed, err := rsa.DecryptOAEP(hash.New(), nil, key, secret, []byte(label+"\x00"))
		if err != nil {
			return nil, wire.ParamError(tpm2.TPMRCValue, 2)
		}
		if len(seed) > hash.Size() {
			return nil, wire.ParamError(tpm2.TPMRCValue, 2)
		}
		return seed, nil
	case *ecdsa.PrivateKey:
		x, y, err := parseECCPoint(secret)
		if err != nil {
			return nil, err
		}
		params := key.Curve.Params()
		xi := new(big.Int).SetBytes(x)
		yi := new(big.Int).SetBytes(y)
		size := (params.BitSize + 7) / 8
		// Out-of-range coordinates would overflow FillBytes; the on-curve
		// check is left to crypto/ecdh's NewPublicKey below.
		if xi.Cmp(params.P) >= 0 || yi.Cmp(params.P) >= 0 {
			return nil, wire.ParamError(tpm2.TPMRCECCPoint, 2)
		}
		point := make([]byte, 1+2*size)
		point[0] = 4
		xi.FillBytes(point[1 : 1+size])
		yi.FillBytes(point[1+size:])
		ecdhKey, err := key.ECDH()
		if err != nil {
			return nil, wire.ParamError(tpm2.TPMRCECCPoint, 2)
		}
		ephPub, err := ecdhKey.Curve().NewPublicKey(point)
		if err != nil {
			return nil, wire.ParamError(tpm2.TPMRCECCPoint, 2)
		}
		z, err := ecdhKey.ECDH(ephPub)
		if err != nil {
			// TPM_RC_NO_RESULT is FMT0, so the reference adds no parameter
			// index to it (RcSafeAddToResult leaves it unchanged).
			return nil, wire.Errorf(tpm2.TPMRCNoResult, "tpmsim: ECC key exchange produced no shared secret")
		}
		raw, err := key.PublicKey.Bytes()
		if err != nil {
			return nil, wire.ParamError(tpm2.TPMRCValue, 2)
		}
		if len(raw) > 0 && raw[0] == 4 && len(raw)%2 == 1 {
			raw = raw[1:]
		}
		ekX := raw[:len(raw)/2]
		return tpm2.KDFe(hash, z, label, x, ekX, hash.Size()*8), nil
	default:
		return nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
}

// parseECCPoint unmarshals the pair of TPM2B_ECC_PARAMETER values the
// reference reads from TPM2B_ENCRYPTED_SECRET for an ECC EK.
func parseECCPoint(secret []byte) (x, y []byte, err error) {
	r := wire.NewReader(secret)
	read := func() ([]byte, error) {
		if r.Remaining() < 2 {
			return nil, wire.ParamError(tpm2.TPMRCInsufficient, 2)
		}
		n := int(r.U16())
		if n > maxECCKeyBytes {
			return nil, wire.ParamError(tpm2.TPMRCSize, 2)
		}
		if r.Remaining() < n {
			return nil, wire.ParamError(tpm2.TPMRCInsufficient, 2)
		}
		return append([]byte(nil), r.Take(n)...), nil
	}
	if x, err = read(); err != nil {
		return nil, nil, err
	}
	if y, err = read(); err != nil {
		return nil, nil, err
	}
	return x, y, nil
}
