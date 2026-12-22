package tpmsim

import (
	"example.org/tpmsim/internal/wire"

	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"encoding/binary"
	"math/big"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// The mobility profile is deliberately narrow: a non-fixed ECC P-256 signing
// child authorized by a duplication policy, duplicated to a restricted
// RSA-2048 storage parent using the standard outer duplication wrapper
// (OAEP "DUPLICATE" seed, AES-128 CFB, SHA-256 outer HMAC). Inner wrappers and
// clear duplication are refused.
const (
	mobilityDigestSize    = 32
	mobilityDuplicateOAEP = "DUPLICATE\x00" // TPM2B_STRING includes the C terminator
)

// mobilityChildIssue validates the public profile shared by Duplicate and
// Import: a non-fixed ECC P-256 unrestricted signing key whose policy digest is
// present. It returns the canonical TPM_RC to attach to the caller's handle or
// parameter index.
func mobilityChildIssue(pub *tpm2.TPMTPublic) (tpm2.TPMRC, string) {
	if pub == nil || pub.Type != tpm2.TPMAlgECC {
		return tpm2.TPMRCType, "tpmsim: mobility child is not an ECC key"
	}
	if pub.NameAlg != tpm2.TPMAlgSHA256 {
		return tpm2.TPMRCHash, "tpmsim: mobility child NameAlg is not SHA-256"
	}
	a := pub.ObjectAttributes
	if a.FixedTPM || a.FixedParent {
		return tpm2.TPMRCAttributes, "tpmsim: mobility child must be non-fixed"
	}
	if a.Restricted || a.Decrypt || !a.SignEncrypt {
		return tpm2.TPMRCAttributes, "tpmsim: mobility child must be an unrestricted signing key"
	}
	if a.EncryptedDuplication {
		return tpm2.TPMRCAttributes, "tpmsim: mobility child cannot require an inner wrapper"
	}
	if len(pub.AuthPolicy.Buffer) != mobilityDigestSize {
		return tpm2.TPMRCSize, "tpmsim: mobility child needs a duplication policy digest"
	}
	nonzero := false
	for _, b := range pub.AuthPolicy.Buffer {
		nonzero = nonzero || b != 0
	}
	if !nonzero {
		return tpm2.TPMRCAttributes, "tpmsim: mobility child policy digest is empty"
	}

	p, err := pub.Parameters.ECCDetail()
	if err != nil {
		return tpm2.TPMRCType, "tpmsim: mobility child has no ECC parameters"
	}
	if p.CurveID != tpm2.TPMECCNistP256 {
		return tpm2.TPMRCCurve, "tpmsim: mobility child curve is not P-256"
	}
	if p.KDF.Scheme != tpm2.TPMAlgNull {
		return tpm2.TPMRCKDF, "tpmsim: mobility child has a KDF"
	}
	if p.Symmetric.Algorithm != tpm2.TPMAlgNull {
		return tpm2.TPMRCSymmetric, "tpmsim: mobility child has symmetric parameters"
	}
	switch p.Scheme.Scheme {
	case tpm2.TPMAlgNull:
	case tpm2.TPMAlgECDSA:
		d, err := p.Scheme.Details.ECDSA()
		if err != nil || d.HashAlg != tpm2.TPMAlgSHA256 {
			return tpm2.TPMRCHash, "tpmsim: mobility child signing hash is not SHA-256"
		}
	default:
		return tpm2.TPMRCScheme, "tpmsim: mobility child scheme is not ECDSA"
	}

	u, err := pub.Unique.ECC()
	if err != nil || len(u.X.Buffer) != 32 || len(u.Y.Buffer) != 32 {
		return tpm2.TPMRCKey, "tpmsim: mobility child ECC point has the wrong size"
	}
	curve, ok := asymCurveByID(tpm2.TPMECCNistP256)
	if !ok {
		return tpm2.TPMRCCurve, "tpmsim: P-256 is unavailable"
	}
	if _, _, _, err := asymECCPointKey(curve, u.X.Buffer, u.Y.Buffer); err != nil {
		return tpm2.TPMRCECCPoint, "tpmsim: mobility child ECC point is not on P-256"
	}
	return 0, ""
}

// mobilityParentIssue validates the required new parent: a restricted RSA-2048
// storage key with SHA-256 NameAlg, null restricted scheme and AES-128 CFB.
func mobilityParentIssue(pub *tpm2.TPMTPublic) (tpm2.TPMRC, string) {
	if pub == nil || pub.Type != tpm2.TPMAlgRSA {
		return tpm2.TPMRCType, "tpmsim: mobility parent is not RSA"
	}
	a := pub.ObjectAttributes
	if !a.Restricted || !a.Decrypt || a.SignEncrypt {
		return tpm2.TPMRCType, "tpmsim: mobility parent is not a restricted storage key"
	}
	if pub.NameAlg != tpm2.TPMAlgSHA256 {
		return tpm2.TPMRCHash, "tpmsim: mobility parent NameAlg is not SHA-256"
	}
	p, err := pub.Parameters.RSADetail()
	if err != nil {
		return tpm2.TPMRCType, "tpmsim: mobility parent has no RSA parameters"
	}
	if p.KeyBits != 2048 {
		return tpm2.TPMRCKeySize, "tpmsim: mobility parent is not RSA-2048"
	}
	if p.Exponent != 0 && p.Exponent != 65537 {
		return tpm2.TPMRCValue, "tpmsim: mobility parent exponent is unsupported"
	}
	if p.Scheme.Scheme != tpm2.TPMAlgNull {
		return tpm2.TPMRCScheme, "tpmsim: mobility parent scheme is not null"
	}
	if p.Symmetric.Algorithm != tpm2.TPMAlgAES {
		return tpm2.TPMRCSymmetric, "tpmsim: mobility parent symmetric algorithm is not AES"
	}
	bits, err := p.Symmetric.KeyBits.AES()
	if err != nil || *bits != tpm2.TPMKeyBits(128) {
		return tpm2.TPMRCSymmetric, "tpmsim: mobility parent symmetric key is not AES-128"
	}
	mode, err := p.Symmetric.Mode.AES()
	if err != nil || *mode != tpm2.TPMAlgCFB {
		return tpm2.TPMRCSymmetric, "tpmsim: mobility parent symmetric mode is not CFB"
	}
	u, err := pub.Unique.RSA()
	if err != nil || len(u.Buffer) != 256 || u.Buffer[0] < 0x80 {
		return tpm2.TPMRCKey, "tpmsim: mobility parent RSA modulus is invalid"
	}
	return 0, ""
}

// cmdDuplicate implements TPM2_Duplicate (Part 3 §13.1).
// Validate the duplication profile and issue the standard TCG outer duplication
// wrapper with no optional inner wrapper.
func cmdDuplicate(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	// authorize already required a real DUP policy tied to this command.
	child, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if child.sequence != nil || child.external || child.Public == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	// Reference order: fixedParent and null nameAlg are checked before the new
	// parent and the wrapper parameters.
	if child.Public.ObjectAttributes.FixedParent {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	if child.Public.NameAlg == tpm2.TPMAlgNull {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}

	encryptionKeyIn := append([]byte(nil), c.p.TPM2B()...)
	symAlg, symBits, _, err := wire.ParseSymDef(c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}

	nullParent := c.handles[1] == tpm2.TPMRHNull
	var parent *object
	if !nullParent {
		parent, err = s.objectAt(c.handles[1], 2)
		if err != nil {
			return nil, nil, err
		}
		if parent.sequence != nil || parent.Public == nil {
			return nil, nil, wire.HandleError(tpm2.TPMRCType, 2)
		}
		if code, _ := mobilityParentIssue(parent.Public); code != 0 {
			return nil, nil, wire.HandleError(code, 2)
		}
	}

	// Match the reference's wrapper-size validation before applying the
	// narrower profile restrictions.
	if child.Public.ObjectAttributes.EncryptedDuplication {
		if symAlg == tpm2.TPMAlgNull {
			return nil, nil, wire.ParamError(tpm2.TPMRCSymmetric, 2)
		}
		if nullParent {
			return nil, nil, wire.HandleError(tpm2.TPMRCHierarchy, 2)
		}
	}
	if symAlg == tpm2.TPMAlgNull {
		if len(encryptionKeyIn) != 0 {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
		}
	} else {
		innerKeySize := int(symBits)
		if len(encryptionKeyIn) != 0 && len(encryptionKeyIn) != (innerKeySize+7)/8 {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
		}
	}
	if nullParent {
		return nil, nil, wire.HandleError(tpm2.TPMRCHierarchy, 2)
	}
	if symAlg != tpm2.TPMAlgNull {
		return nil, nil, wire.ParamError(tpm2.TPMRCSymmetric, 2)
	}

	if code, _ := mobilityChildIssue(child.Public); code != 0 {
		return nil, nil, wire.HandleError(code, 1)
	}
	priv, ok := child.Priv.(*ecdsa.PrivateKey)
	if !ok || priv == nil || priv.Curve != elliptic.P256() {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	wantPub, err := tpm2.Pub(*child.Public)
	if err != nil || !imageKeyEqual(wantPub, priv.Public()) {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if len(child.Auth) > mobilityDigestSize {
		return nil, nil, wire.HandleError(tpm2.TPMRCSize, 1)
	}

	// Standard TPMT_SENSITIVE: pad authValue to the object NameAlg digest,
	// leave the non-parent seed empty, and carry the P-256 scalar.
	auth := make([]byte, mobilityDigestSize)
	copy(auth, child.Auth)
	scalar, err := priv.Bytes()
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	sensitive := tpm2.TPMTSensitive{
		SensitiveType: tpm2.TPMAlgECC,
		AuthValue:     tpm2.TPM2BAuth{Buffer: auth},
		SeedValue:     tpm2.TPM2BDigest{},
		Sensitive: tpm2.NewTPMUSensitiveComposite(
			tpm2.TPMAlgECC,
			&tpm2.TPM2BECCParameter{Buffer: scalar},
		),
	}
	encapsulationKey, err := tpm2.ImportEncapsulationKey(parent.Public)
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 2)
	}
	duplicate, encSecret, err := tpm2.CreateDuplicate(
		s.cfg.rand, encapsulationKey, child.Name, tpm2.Marshal(sensitive),
	)
	if err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: duplicating object: %v", err)
	}

	var w wire.Writer
	w.TPM2B(nil) // encryptionKeyOut: no inner wrapper
	w.TPM2B(duplicate)
	w.TPM2B(encSecret)
	return nil, w.Bytes(), nil
}

// mobilityDecryptSeed opens the standard RSA-OAEP outer seed with the
// "DUPLICATE" label.
func mobilityDecryptSeed(s *TPM, parent *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != parent.Size() ||
		new(big.Int).SetBytes(ciphertext).Cmp(parent.N) >= 0 {
		return nil, wire.ParamError(tpm2.TPMRCSize, 4)
	}
	h, ok := tpmalg.CryptoHash(tpm2.TPMAlgSHA256)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: SHA-256 is unavailable")
	}
	seed, err := rsa.DecryptOAEP(h.New(), s.cfg.rand, parent, ciphertext, []byte(mobilityDuplicateOAEP))
	if err != nil {
		return nil, wire.ParamError(tpm2.TPMRCValue, 4)
	}
	if len(seed) > mobilityDigestSize {
		return nil, wire.ParamError(tpm2.TPMRCValue, 4)
	}
	return seed, nil
}

// mobilityUnwrapDuplicate verifies the standard outer HMAC before decrypting
// the AES-128 CFB wrapper, then unmarshals the TPM2B_SENSITIVE payload.
func mobilityUnwrapDuplicate(seed, name, duplicate []byte) (*tpm2.TPMTSensitive, error) {
	h, ok := tpmalg.CryptoHash(tpm2.TPMAlgSHA256)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: SHA-256 is unavailable")
	}
	if len(duplicate) < 2 {
		return nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}
	integritySize := int(binary.BigEndian.Uint16(duplicate[:2]))
	if integritySize > 64 || len(duplicate) < 2+integritySize {
		return nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}
	outerHMAC := duplicate[2 : 2+integritySize]
	ciphertext := duplicate[2+integritySize:]

	integrityKey := tpm2.KDFa(h, seed, "INTEGRITY", nil, nil, h.Size()*8)
	mac := hmac.New(h.New, integrityKey)
	mac.Write(ciphertext)
	mac.Write(name)
	if integritySize != h.Size() || !hmac.Equal(mac.Sum(nil), outerHMAC) {
		return nil, wire.ParamError(tpm2.TPMRCIntegrity, 3)
	}

	storageKey := tpm2.KDFa(h, seed, "STORAGE", name, nil, 128)
	block, err := aes.NewCipher(storageKey)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: outer duplicate cipher: %v", err)
	}
	plain := make([]byte, len(ciphertext))
	//lint:ignore SA1019 TCG outer duplication requires AES-CFB. The outer HMAC has already been checked.
	cipher.NewCFBDecrypter(block, make([]byte, block.BlockSize())).XORKeyStream(plain, ciphertext)
	if len(plain) < 2 {
		return nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}
	bodySize := int(binary.BigEndian.Uint16(plain[:2]))
	body := plain[2:]
	if bodySize != len(body) {
		return nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}
	sensitive, err := tpm2.Unmarshal[tpm2.TPMTSensitive](body)
	if err != nil || len(tpm2.Marshal(*sensitive)) != len(body) {
		return nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}
	return sensitive, nil
}

// mobilitySensitiveSigner checks the recovered sensitive profile and binding,
// returning the canonical authValue and P-256 signer.
func mobilitySensitiveSigner(pub *tpm2.TPMTPublic, sensitive *tpm2.TPMTSensitive) ([]byte, *ecdsa.PrivateKey, error) {
	if sensitive == nil || tpm2.TPMAlgID(sensitive.SensitiveType) != pub.Type {
		return nil, nil, wire.ParamError(tpm2.TPMRCType, 3)
	}
	if len(sensitive.AuthValue.Buffer) > mobilityDigestSize {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}
	ecc, err := sensitive.Sensitive.ECC()
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCType, 3)
	}
	if len(ecc.Buffer) == 0 || len(ecc.Buffer) > 32 {
		return nil, nil, wire.ParamError(tpm2.TPMRCKeySize, 3)
	}
	scalar := make([]byte, 32)
	copy(scalar[32-len(ecc.Buffer):], ecc.Buffer)
	priv, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalar)
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCKeySize, 3)
	}
	wantPub, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCKey, 2)
	}
	if !imageKeyEqual(wantPub, priv.Public()) {
		return nil, nil, wire.Errorf(tpm2.TPMRCBinding, "tpmsim: duplicate is not bound to objectPublic")
	}
	auth := append([]byte(nil), bytes.TrimRight(sensitive.AuthValue.Buffer, "\x00")...)
	return auth, priv, nil
}

// cmdImport implements TPM2_Import (Part 3 §13.3).
// Validate the parent/public profiles and standard outer container, then
// reinstall the recovered key through the simulator's private envelope for
// TPM2_Load.
func cmdImport(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	parent, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	encryptionKey := append([]byte(nil), c.p.TPM2B()...)
	pub, err := c.p.Public()
	if err != nil {
		return nil, nil, err
	}
	duplicate := append([]byte(nil), c.p.TPM2B()...)
	inSymSeed := append([]byte(nil), c.p.TPM2B()...)
	symAlg, symBits, _, err := wire.ParseSymDef(c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}

	// Reference validation order: fixed attributes, parent storage profile,
	// wrapper parameter sizes, outer seed, name, duplicate, then object load.
	attrs := pub.ObjectAttributes
	if attrs.FixedTPM || attrs.FixedParent {
		return nil, nil, wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	if parent.sequence != nil || parent.external || parent.Priv == nil || parent.Public == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	if code, _ := mobilityParentIssue(parent.Public); code != 0 {
		return nil, nil, wire.HandleError(code, 1)
	}
	rsaPriv, err := asymRSAPrivateKey(parent)
	if err != nil {
		return nil, nil, err
	}

	if symAlg != tpm2.TPMAlgNull {
		innerKeySize := int(symBits)
		if len(encryptionKey) != (innerKeySize+7)/8 {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
		}
	} else {
		if len(encryptionKey) != 0 {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
		}
		if attrs.EncryptedDuplication {
			return nil, nil, wire.ParamError(tpm2.TPMRCAttributes, 1)
		}
	}
	if symAlg != tpm2.TPMAlgNull {
		return nil, nil, wire.ParamError(tpm2.TPMRCSymmetric, 5)
	}
	if len(inSymSeed) == 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCAttributes, 4)
	}

	seed, err := mobilityDecryptSeed(s, rsaPriv, inSymSeed)
	if err != nil {
		return nil, nil, err
	}
	name, err := objectName(pub)
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCHash, 2)
	}
	sensitive, err := mobilityUnwrapDuplicate(seed, name, duplicate)
	if err != nil {
		return nil, nil, err
	}
	if len(sensitive.SeedValue.Buffer) > mobilityDigestSize {
		return nil, nil, wire.ParamError(tpm2.TPMRCKeySize, 3)
	}
	if code, _ := mobilityChildIssue(pub); code != 0 {
		return nil, nil, wire.ParamError(code, 2)
	}
	auth, priv, err := mobilitySensitiveSigner(pub, sensitive)
	if err != nil {
		return nil, nil, err
	}
	blob, err := s.encodePrivate(pub, priv, auth, nil, parent)
	if err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: wrapping imported key: %v", err)
	}

	var w wire.Writer
	w.TPM2B(blob)
	return nil, w.Bytes(), nil
}
