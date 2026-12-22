package tpmsim

import (
	"example.org/tpmsim/internal/wire"

	"crypto/hmac"
	"io"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// This file owns keyed-hash HMAC child keys and the HMAC/HMAC_Start commands.
// A keyed-hash public area is either sealed data (TPM_ALG_NULL scheme) or an
// HMAC signing key. HMAC key material lives only in object.sealed; the public
// Unique binds a fresh seed to that material, and wrapSealed protects it under
// the authenticated parent.

// isHMACPublic reports whether pub names a keyed-hash HMAC key. It selects the
// HMAC template checks rather than the sealed-data checks, including when the
// rest of the template is malformed and must be refused.
func isHMACPublic(pub *tpm2.TPMTPublic) bool {
	if pub == nil || pub.Type != tpm2.TPMAlgKeyedHash {
		return false
	}
	p, err := pub.Parameters.KeyedHashDetail()
	return err == nil && p.Scheme.Scheme == tpm2.TPMAlgHMAC
}

// checkHMACTemplate validates the public area of an HMAC child. It follows the
// reference's keyed-hash SchemeChecks and PublicAttributesValidation, limited
// to the HMAC signing objects this simulator can use: a signing, non-decrypting
// key with an HMAC scheme over an implemented hash.
func checkHMACTemplate(pub *tpm2.TPMTPublic) error {
	if pub == nil || pub.Type != tpm2.TPMAlgKeyedHash {
		return wire.ParamError(tpm2.TPMRCType, 2)
	}
	a := pub.ObjectAttributes
	// A keyed-hash scheme is HMAC only when sign is set and decrypt is clear.
	if a.SignEncrypt == a.Decrypt {
		return wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	if a.Restricted || a.Decrypt {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	if a.FixedTPM != a.FixedParent || (a.FixedTPM && a.EncryptedDuplication) {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	p, err := pub.Parameters.KeyedHashDetail()
	if err != nil || p.Scheme.Scheme != tpm2.TPMAlgHMAC {
		return wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	d, err := p.Scheme.Details.HMAC()
	if err != nil {
		return wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	if _, ok := tpmalg.LookupHash(d.HashAlg); !ok {
		return wire.ParamError(tpm2.TPMRCHash, 2)
	}
	size := tpmalg.DigestSize(pub.NameAlg)
	if size == 0 {
		return wire.ParamError(tpm2.TPMRCHash, 2)
	}
	if n := len(pub.AuthPolicy.Buffer); n != 0 && n != size {
		return wire.ParamError(tpm2.TPMRCSize, 2)
	}
	if !a.UserWithAuth && len(pub.AuthPolicy.Buffer) == 0 {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	return nil
}

// createHMAC creates an HMAC child under parent. The caller may supply the key
// material or let the TPM generate a digest-sized key. A fresh seed is hashed
// with the key into Unique, and wrapSealed keeps the key only in the private
// envelope, authenticated with the parent's Qualified Name and public area.
func (s *TPM) createHMAC(parent *object, pub *tpm2.TPMTPublic, auth, data []byte) ([]byte, error) {
	if parent == nil || parent.Public == nil ||
		!parent.Public.ObjectAttributes.Restricted || !parent.Public.ObjectAttributes.Decrypt ||
		parent.Public.Type == tpm2.TPMAlgKeyedHash {
		return nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	if err := checkHMACTemplate(pub); err != nil {
		return nil, err
	}
	a := pub.ObjectAttributes
	if (!a.SensitiveDataOrigin && len(data) == 0) || (a.SensitiveDataOrigin && len(data) != 0) {
		return nil, wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	if !parent.Public.ObjectAttributes.FixedTPM {
		if a.FixedTPM || a.EncryptedDuplication != parent.Public.ObjectAttributes.EncryptedDuplication {
			return nil, wire.ParamError(tpm2.TPMRCAttributes, 2)
		}
	}
	p, err := pub.Parameters.KeyedHashDetail()
	if err != nil {
		return nil, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	d, err := p.Scheme.Details.HMAC()
	if err != nil {
		return nil, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	h, ok := tpmalg.LookupHash(d.HashAlg)
	if !ok {
		return nil, wire.ParamError(tpm2.TPMRCHash, 2)
	}
	if len(data) > h.New().BlockSize() {
		return nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	key := data
	if len(key) == 0 {
		key = make([]byte, h.Size())
		if _, err := io.ReadFull(s.cfg.rand, key); err != nil {
			return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: generating HMAC key: %v", err)
		}
	}
	salt := make([]byte, tpmalg.DigestSize(pub.NameAlg))
	if _, err := io.ReadFull(s.cfg.rand, salt); err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: HMAC key seed: %v", err)
	}
	unique := tpmalg.Digest(pub.NameAlg, concat(salt, key))
	pub.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgKeyedHash, &tpm2.TPM2BDigest{Buffer: unique})
	return s.wrapSealed(parent, pub, auth, key)
}

// hmacKeyCheck applies the HMAC command's key rules in the reference order:
// keyed-hash type, unrestricted, signing, and private key material present.
func hmacKeyCheck(obj *object) error {
	if obj.sequence != nil || obj.Public == nil {
		return wire.HandleError(tpm2.TPMRCType, 1)
	}
	pub := obj.Public
	if pub.Type != tpm2.TPMAlgKeyedHash {
		return wire.HandleError(tpm2.TPMRCType, 1)
	}
	a := pub.ObjectAttributes
	if a.Restricted {
		return wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	if !a.SignEncrypt {
		return wire.HandleError(tpm2.TPMRCKey, 1)
	}
	p, err := pub.Parameters.KeyedHashDetail()
	if err != nil || (p.Scheme.Scheme != tpm2.TPMAlgHMAC && p.Scheme.Scheme != tpm2.TPMAlgNull) {
		return wire.HandleError(tpm2.TPMRCType, 1)
	}
	if len(obj.sealed) == 0 {
		return wire.HandleError(tpm2.TPMRCKey, 1)
	}
	return nil
}

// hmacSelectHash resolves the HMAC hash from the key's default scheme and the
// command input, as the reference does: a key default wins and the input must
// be NULL or match it; a NULL default takes the input. No result is
// TPM_RC_VALUE at the hashAlg parameter.
func hmacSelectHash(pub *tpm2.TPMTPublic, in tpm2.TPMAlgID) (tpm2.TPMAlgID, error) {
	p, err := pub.Parameters.KeyedHashDetail()
	if err != nil || (p.Scheme.Scheme != tpm2.TPMAlgHMAC && p.Scheme.Scheme != tpm2.TPMAlgNull) {
		return 0, wire.HandleError(tpm2.TPMRCType, 1)
	}
	hashAlg := in
	if p.Scheme.Scheme != tpm2.TPMAlgNull {
		d, err := p.Scheme.Details.HMAC()
		if err != nil {
			return 0, wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		hashAlg = d.HashAlg
		if in != tpm2.TPMAlgNull && in != hashAlg {
			hashAlg = tpm2.TPMAlgNull
		}
	}
	if hashAlg == tpm2.TPMAlgNull {
		return 0, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	if _, ok := tpmalg.LookupHash(hashAlg); !ok {
		return 0, wire.ParamError(tpm2.TPMRCHash, 2)
	}
	return hashAlg, nil
}

// cmdHMAC implements TPM2_HMAC (Part 3 §15.5). Parse the bounded buffer and
// requested hash, validate the key role and scheme, then compute the MAC with
// the key from the sealed object field.
func cmdHMAC(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	buffer, err := sequenceB2(c.p, maxSequenceBuffer, 1)
	if err != nil {
		return nil, nil, err
	}
	inHash := tpm2.TPMAlgID(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if err := hmacKeyCheck(obj); err != nil {
		return nil, nil, err
	}
	hashAlg, err := hmacSelectHash(obj.Public, inHash)
	if err != nil {
		return nil, nil, err
	}
	h, ok := tpmalg.LookupHash(hashAlg)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCHash, 2)
	}
	mac := hmac.New(h.New, obj.sealed)
	mac.Write(buffer)
	var w wire.Writer
	w.TPM2B(mac.Sum(nil))
	return nil, w.Bytes(), nil
}

// cmdHMACStart implements TPM2_HMAC_Start (Part 3 §17.2). Validate the key and
// hash selection, allocate a normal sequence, and replace its plain hash state
// with resumable HMAC states keyed by the object's sealed material.
func cmdHMACStart(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	auth, err := sequenceB2(c.p, maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	inHash := tpm2.TPMAlgID(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if err := hmacKeyCheck(obj); err != nil {
		return nil, nil, err
	}
	hashAlg, err := hmacSelectHash(obj.Public, inHash)
	if err != nil {
		return nil, nil, err
	}
	h, ok := tpmalg.LookupHash(hashAlg)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCHash, 2)
	}
	seqObj, err := s.addSequence(hashAlg, auth)
	if err != nil {
		return nil, nil, err
	}
	st := seqObj.sequence
	st.state, st.outer = h.HMACStates(obj.sealed)
	var w wire.Writer
	w.U32(uint32(seqObj.Handle))
	return w.Bytes()[:4], nil, nil
}
