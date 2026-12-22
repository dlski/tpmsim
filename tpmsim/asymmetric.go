package tpmsim

import (
	"bytes"

	"example.org/tpmsim/internal/wire"

	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"math/big"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// Asymmetric command actions: RSA encryption/decryption and ECDH. The
// standard library supplies the RSA padding/encryption operations and ECDH
// scalar multiplication; this file only maps TPM schemes and wire types onto
// them and applies the reference's key-usage rules.

const (
	// asymMaxRSABytes is MAX_RSA_KEY_BYTES for the largest key profile.
	asymMaxRSABytes = 512
	// asymMaxLabelBytes is sizeof(TPMT_HA), the reference bound for TPM2B_DATA.
	asymMaxLabelBytes = 66
)

// rsaDecryptScheme is a resolved TPMT_RSA_DECRYPT.
type rsaDecryptScheme struct {
	alg  tpm2.TPMAlgID // NULL, RSAES, or OAEP
	hash tpm2.TPMAlgID // OAEP hash, otherwise NULL
}

// asymReadB2 reads a bounded TPM2B parameter.
func asymReadB2(r *wire.Reader, maxBytes, param int) ([]byte, error) {
	if r.Err() != nil {
		return nil, r.Err()
	}
	if r.Remaining() < 2 {
		r.Fail()
		return nil, r.Err()
	}
	n := int(r.U16())
	if n > maxBytes {
		return nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	if r.Remaining() < n {
		r.Fail()
		return nil, r.Err()
	}
	return append([]byte(nil), r.Take(n)...), nil
}

// asymParseRSADecryptScheme reads a TPMT_RSA_DECRYPT from the wire.
func asymParseRSADecryptScheme(r *wire.Reader) (rsaDecryptScheme, error) {
	if r.Err() != nil {
		return rsaDecryptScheme{}, r.Err()
	}
	if r.Remaining() < 2 {
		r.Fail()
		return rsaDecryptScheme{}, r.Err()
	}
	alg := tpm2.TPMAlgID(r.U16())
	switch alg {
	case tpm2.TPMAlgNull, tpm2.TPMAlgRSAES:
		return rsaDecryptScheme{alg: alg, hash: tpm2.TPMAlgNull}, nil
	case tpm2.TPMAlgOAEP:
		if r.Remaining() < 2 {
			r.Fail()
			return rsaDecryptScheme{}, r.Err()
		}
		hash := tpm2.TPMAlgID(r.U16())
		if _, ok := tpmalg.LookupHash(hash); !ok {
			return rsaDecryptScheme{}, wire.ParamError(tpm2.TPMRCHash, 2)
		}
		return rsaDecryptScheme{alg: alg, hash: hash}, nil
	default:
		return rsaDecryptScheme{}, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
}

// asymRSAPublicScheme returns the default decryption scheme in an RSA key's
// public area.
func asymRSAPublicScheme(pub *tpm2.TPMTPublic) (rsaDecryptScheme, bool) {
	p, err := pub.Parameters.RSADetail()
	if err != nil {
		return rsaDecryptScheme{}, false
	}
	switch p.Scheme.Scheme {
	case tpm2.TPMAlgNull:
		return rsaDecryptScheme{alg: tpm2.TPMAlgNull, hash: tpm2.TPMAlgNull}, true
	case tpm2.TPMAlgRSAES:
		return rsaDecryptScheme{alg: tpm2.TPMAlgRSAES, hash: tpm2.TPMAlgNull}, true
	case tpm2.TPMAlgOAEP:
		d, err := p.Scheme.Details.OAEP()
		if err != nil {
			return rsaDecryptScheme{}, false
		}
		return rsaDecryptScheme{alg: tpm2.TPMAlgOAEP, hash: d.HashAlg}, true
	}
	return rsaDecryptScheme{}, false
}

// asymResolveRSADecrypt chooses between the key default and the input scheme,
// as CryptRsaSelectScheme does, and checks the padding is supported.
func asymResolveRSADecrypt(pub *tpm2.TPMTPublic, in rsaDecryptScheme) (rsaDecryptScheme, tpmalg.Hash, error) {
	obj, ok := asymRSAPublicScheme(pub)
	if !ok {
		return rsaDecryptScheme{}, tpmalg.Hash{}, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	var sc rsaDecryptScheme
	switch {
	case obj.alg == tpm2.TPMAlgNull:
		sc = in
	case in.alg == tpm2.TPMAlgNull:
		sc = obj
	case obj.alg == in.alg && (in.alg != tpm2.TPMAlgOAEP || obj.hash == in.hash):
		sc = in
	default:
		return rsaDecryptScheme{}, tpmalg.Hash{}, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	// Our advertised encryption profile is OAEP. Raw RSA and legacy RSAES are outside it.
	switch sc.alg {
	case tpm2.TPMAlgOAEP:
		h, ok := tpmalg.LookupHash(sc.hash)
		if !ok {
			return rsaDecryptScheme{}, tpmalg.Hash{}, wire.ParamError(tpm2.TPMRCHash, 2)
		}
		return sc, h, nil
	default:
		return rsaDecryptScheme{}, tpmalg.Hash{}, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
}

// asymRSAPublicKey converts the public area to a standard-library key. It
// deliberately never consults Priv, so public-only objects can encrypt.
func asymRSAPublicKey(obj *object) (*rsa.PublicKey, error) {
	k, err := tpm2.Pub(*obj.Public)
	if err != nil {
		return nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	pub, ok := k.(*rsa.PublicKey)
	if !ok || pub.N == nil || pub.N.Sign() <= 0 {
		return nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	return pub, nil
}

// asymRSAPrivateKey returns the private key and verifies it matches the public
// area. A public-only object has no Priv and is refused for private actions.
func asymRSAPrivateKey(obj *object) (*rsa.PrivateKey, error) {
	priv, ok := obj.Priv.(*rsa.PrivateKey)
	if !ok || priv == nil || priv.N == nil {
		return nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	pub, err := asymRSAPublicKey(obj)
	if err != nil {
		return nil, err
	}
	if priv.N.Cmp(pub.N) != 0 || priv.E != pub.E {
		return nil, wire.Errorf(tpm2.TPMRCBinding, "tpmsim: RSA public and private parts are not bound")
	}
	return priv, nil
}

// cmdRSAEncrypt implements TPM2_RSA_Encrypt (Part 3 §14.2).
// Validate the public key, padding scheme and label; encrypt with the public
// modulus without requiring a loaded private part.
func cmdRSAEncrypt(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if obj.Public.Type != tpm2.TPMAlgRSA {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if !obj.Public.ObjectAttributes.Decrypt {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	// Parse message, scheme and label in wire order before any action.
	message, err := asymReadB2(c.p, asymMaxRSABytes, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := asymParseRSADecryptScheme(c.p)
	if err != nil {
		return nil, nil, err
	}
	label, err := asymReadB2(c.p, asymMaxLabelBytes, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	// A TPM label is empty or NUL-terminated; OAEP hashes the given bytes.
	if len(label) != 0 && label[len(label)-1] != 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	_, h, err := asymResolveRSADecrypt(obj.Public, inScheme)
	if err != nil {
		return nil, nil, err
	}
	pub, err := asymRSAPublicKey(obj)
	if err != nil {
		return nil, nil, err
	}
	out, err := rsa.EncryptOAEP(h.New(), s.cfg.rand, pub, message, label)
	if err != nil {
		if errors.Is(err, rsa.ErrMessageTooLong) {
			return nil, nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: RSA message is too long for the scheme")
		}
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: RSA encryption failed")
	}
	var w wire.Writer
	w.TPM2B(out)
	return nil, w.Bytes(), nil
}

// cmdRSADecrypt implements TPM2_RSA_Decrypt (Part 3 §14.3).
// Require an unrestricted decryption key, validate ciphertext size and scheme
// before removing padding with the loaded private key.
func cmdRSADecrypt(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if obj.Public.Type != tpm2.TPMAlgRSA {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if obj.Public.ObjectAttributes.Restricted || !obj.Public.ObjectAttributes.Decrypt {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	cipherText, err := asymReadB2(c.p, asymMaxRSABytes, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := asymParseRSADecryptScheme(c.p)
	if err != nil {
		return nil, nil, err
	}
	label, err := asymReadB2(c.p, asymMaxLabelBytes, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if len(label) != 0 && label[len(label)-1] != 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	_, h, err := asymResolveRSADecrypt(obj.Public, inScheme)
	if err != nil {
		return nil, nil, err
	}
	priv, err := asymRSAPrivateKey(obj)
	if err != nil {
		return nil, nil, err
	}
	if len(cipherText) != priv.Size() {
		return nil, nil, wire.Errorf(tpm2.TPMRCSize, "tpmsim: RSA ciphertext is not the modulus size")
	}
	if new(big.Int).SetBytes(cipherText).Cmp(priv.N) >= 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCSize, "tpmsim: RSA ciphertext is not less than the modulus")
	}
	out, err := rsa.DecryptOAEP(h.New(), s.cfg.rand, priv, cipherText, label)
	if err != nil {
		if errors.Is(err, rsa.ErrDecryption) {
			return nil, nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: RSA decoding failed")
		}
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: RSA decryption failed")
	}
	var w wire.Writer
	w.TPM2B(out)
	return nil, w.Bytes(), nil
}

// asymCurve groups the standard-library representations of one supported NIST
// curve and the KDF hash the reference reports in ECC_Parameters.
type asymCurve struct {
	id       tpm2.TPMECCCurve
	size     int
	ecdh     ecdh.Curve
	elliptic elliptic.Curve
	kdfHash  tpm2.TPMAlgID
}

// asymCurveByID maps the platform NIST curves to standard-library curves.
func asymCurveByID(id tpm2.TPMECCCurve) (asymCurve, bool) {
	switch id {
	case tpm2.TPMECCNistP256:
		return asymCurve{id: id, size: 32, ecdh: ecdh.P256(), elliptic: elliptic.P256(), kdfHash: tpm2.TPMAlgSHA256}, true
	case tpm2.TPMECCNistP384:
		return asymCurve{id: id, size: 48, ecdh: ecdh.P384(), elliptic: elliptic.P384(), kdfHash: tpm2.TPMAlgSHA384}, true
	case tpm2.TPMECCNistP521:
		return asymCurve{id: id, size: 66, ecdh: ecdh.P521(), elliptic: elliptic.P521(), kdfHash: tpm2.TPMAlgSHA512}, true
	}
	return asymCurve{}, false
}

// asymECCCoord reads one TPM2B_ECC_PARAMETER bounded like the reference.
func asymECCCoord(r *wire.Reader, param int) ([]byte, error) {
	if r.Remaining() < 2 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	n := int(r.U16())
	if n > maxECCKeyBytes {
		return nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	if r.Remaining() < n {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	return append([]byte(nil), r.Take(n)...), nil
}

// asymParseECCPoint reads a TPM2B_ECC_POINT and checks its outer size.
func asymParseECCPoint(r *wire.Reader, param int) (x, y []byte, err error) {
	if r.Remaining() < 2 {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	n := int(r.U16())
	if n == 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	if n > r.Remaining() {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	br := wire.NewReader(r.Take(n))
	if x, err = asymECCCoord(br, param); err != nil {
		return nil, nil, err
	}
	if y, err = asymECCCoord(br, param); err != nil {
		return nil, nil, err
	}
	if br.Remaining() != 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	return x, y, nil
}

// asymECCPointKey validates a point on a supported curve through crypto/ecdh
// and also returns its coordinates for full-point scalar multiplication.
func asymECCPointKey(curve asymCurve, x, y []byte) (*ecdh.PublicKey, *big.Int, *big.Int, error) {
	if len(x) > curve.size || len(y) > curve.size {
		return nil, nil, nil, wire.Errorf(tpm2.TPMRCECCPoint, "tpmsim: ECC point coordinate is too large")
	}
	xi := new(big.Int).SetBytes(x)
	yi := new(big.Int).SetBytes(y)
	p := curve.elliptic.Params().P
	if xi.Cmp(p) >= 0 || yi.Cmp(p) >= 0 {
		return nil, nil, nil, wire.Errorf(tpm2.TPMRCECCPoint, "tpmsim: ECC point coordinate is out of range")
	}
	uncompressed := make([]byte, 1+2*curve.size)
	uncompressed[0] = 4
	xi.FillBytes(uncompressed[1 : 1+curve.size])
	yi.FillBytes(uncompressed[1+curve.size:])
	pub, err := curve.ecdh.NewPublicKey(uncompressed)
	if err != nil {
		return nil, nil, nil, wire.Errorf(tpm2.TPMRCECCPoint, "tpmsim: ECC point is not on the curve")
	}
	return pub, xi, yi, nil
}

// asymSharedPoint computes the shared point. crypto/ecdh provides the shared
// secret (the X coordinate); the standard library's curve arithmetic provides
// Y so the TPM2B_ECC_POINT has both coordinates as the reference emits them.
func asymSharedPoint(curve asymCurve, priv *ecdh.PrivateKey, peer *ecdh.PublicKey, peerX, peerY *big.Int) (x, y []byte, err error) {
	secret, err := priv.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	//lint:ignore SA1019 TPM2B_ECC_POINT needs Y as well as X. Only validated NIST points reach this operation and crypto/ecdh independently checks X.
	sx, sy := curve.elliptic.ScalarMult(peerX, peerY, priv.Bytes())
	if sx == nil || sy == nil {
		return nil, nil, errAsymNoResult
	}
	checkX := make([]byte, curve.size)
	sx.FillBytes(checkX)
	if !bytes.Equal(checkX, secret) {
		return nil, nil, errors.New("tpmsim: ECC shared-point mismatch")
	}
	fixedY := make([]byte, curve.size)
	sy.FillBytes(fixedY)
	return secret, fixedY, nil
}

// asymWriteECCPoint writes a TPM2B_ECC_POINT.
func asymWriteECCPoint(w *wire.Writer, x, y []byte) {
	var point wire.Writer
	point.TPM2B(x)
	point.TPM2B(y)
	w.TPM2B(point.Bytes())
}

// cmdECDHKeyGen implements TPM2_ECDH_KeyGen (Part 3 §14.4).
// Only the ECC public key is used: generate an ephemeral key and return both
// the shared point and the ephemeral public point.
func cmdECDHKeyGen(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if obj.Public.Type != tpm2.TPMAlgECC {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	params, err := obj.Public.Parameters.ECCDetail()
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	curve, ok := asymCurveByID(params.CurveID)
	if !ok {
		return nil, nil, wire.Errorf(tpm2.TPMRCCurve, "tpmsim: unsupported ECC curve")
	}
	point, err := obj.Public.Unique.ECC()
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	keyPub, keyX, keyY, err := asymECCPointKey(curve, point.X.Buffer, point.Y.Buffer)
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	ephemeral, err := curve.ecdh.GenerateKey(s.cfg.rand)
	if err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: ECC ephemeral key generation failed")
	}
	zx, zy, err := asymSharedPoint(curve, ephemeral, keyPub, keyX, keyY)
	if err != nil {
		if errors.Is(err, errAsymNoResult) {
			return nil, nil, wire.Errorf(tpm2.TPMRCNoResult, "tpmsim: ECC key exchange produced no result")
		}
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	raw := ephemeral.PublicKey().Bytes()
	if len(raw) != 1+2*curve.size || raw[0] != 4 {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: ECC ephemeral public point encoding failed")
	}
	var w wire.Writer
	asymWriteECCPoint(&w, zx, zy)
	asymWriteECCPoint(&w, raw[1:1+curve.size], raw[1+curve.size:])
	return nil, w.Bytes(), nil
}

// cmdECDHZGen implements TPM2_ECDH_ZGen (Part 3 §14.5).
// Require an unrestricted decryption ECC key and multiply the private scalar
// by a validated input point.
func cmdECDHZGen(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if obj.Public.Type != tpm2.TPMAlgECC {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if obj.Public.ObjectAttributes.Restricted || !obj.Public.ObjectAttributes.Decrypt {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	params, err := obj.Public.Parameters.ECCDetail()
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if params.Scheme.Scheme != tpm2.TPMAlgNull && params.Scheme.Scheme != tpm2.TPMAlgECDH {
		return nil, nil, wire.HandleError(tpm2.TPMRCScheme, 1)
	}
	x, y, err := asymParseECCPoint(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	curve, ok := asymCurveByID(params.CurveID)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCCurve, 1)
	}
	peer, peerX, peerY, err := asymECCPointKey(curve, x, y)
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCECCPoint, 1)
	}
	priv, ok := obj.Priv.(*ecdsa.PrivateKey)
	if !ok || priv == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if priv.Curve != curve.elliptic {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	ecdhPriv, err := priv.ECDH()
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	zx, zy, err := asymSharedPoint(curve, ecdhPriv, peer, peerX, peerY)
	if err != nil {
		if errors.Is(err, errAsymNoResult) {
			return nil, nil, wire.Errorf(tpm2.TPMRCNoResult, "tpmsim: ECC key exchange produced no result")
		}
		return nil, nil, wire.ParamError(tpm2.TPMRCECCPoint, 1)
	}
	var w wire.Writer
	asymWriteECCPoint(&w, zx, zy)
	return nil, w.Bytes(), nil
}

// errAsymNoResult distinguishes a point-at-infinity result when shared point
// helpers report one. The standard-library scalar multiplication signals it by
// returning nil coordinates.
var errAsymNoResult = errors.New("tpmsim: ECC no result")

// asymFixedBytes encodes v left-padded to size bytes.
func asymFixedBytes(v *big.Int, size int) []byte {
	out := make([]byte, size)
	if v != nil {
		v.FillBytes(out)
	}
	return out
}

// cmdECCParameters implements TPM2_ECC_Parameters (Part 3 §14.6).
// Return the current curve parameters and reference KDF/sign defaults.
func cmdECCParameters(_ *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if c.p.Remaining() < 2 {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	id := tpm2.TPMECCCurve(c.p.U16())
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	curve, ok := asymCurveByID(id)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCCurve, 1)
	}
	p := curve.elliptic.Params()
	// NIST prime curves use a = p - 3 and cofactor h = 1.
	a := new(big.Int).Sub(p.P, big.NewInt(3))
	var w wire.Writer
	w.U16(uint16(curve.id))
	w.U16(uint16(p.BitSize))
	w.U16(uint16(tpm2.TPMAlgKDF1SP80056A))
	w.U16(uint16(curve.kdfHash))
	w.U16(uint16(tpm2.TPMAlgNull))
	w.TPM2B(asymFixedBytes(p.P, curve.size))
	w.TPM2B(a.Bytes())
	w.TPM2B(p.B.Bytes())
	w.TPM2B(asymFixedBytes(p.Gx, curve.size))
	w.TPM2B(asymFixedBytes(p.Gy, curve.size))
	w.TPM2B(p.N.Bytes())
	w.TPM2B(big.NewInt(1).Bytes())
	return nil, w.Bytes(), nil
}
