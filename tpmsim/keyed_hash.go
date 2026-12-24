package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"

	"crypto/hmac"
	"io"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// A keyed-hash public area can represent sealed data (TPM_ALG_NULL) or an HMAC
// signing key. Both keep the sensitive bytes in object.sealed.

// Route even a malformed HMAC template through HMAC checks to preserve the
// error selector.
func isHMACPublic(pub *tpm2.TPMTPublic) bool {
	if pub == nil || pub.Type != tpm2.TPMAlgKeyedHash {
		return false
	}
	p, err := pub.Parameters.KeyedHashDetail()
	return err == nil && p.Scheme.Scheme == tpm2.TPMAlgHMAC
}

// checkHMACTemplate accepts signing-only HMAC children with a supported hash.
func checkHMACTemplate(pub *tpm2.TPMTPublic) error {
	if pub == nil || pub.Type != tpm2.TPMAlgKeyedHash {
		return wire.ParamError(tpm2.TPMRCType, 2)
	}
	a := pub.ObjectAttributes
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

// createHMAC uses a digest-sized key when generating the material locally. A
// fresh seed binds the key to its public Unique.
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

// hmacSelectHash requires either a key default or an explicit hash. When both
// are set they must agree.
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

// cmdHMAC implements TPM2_HMAC (Part 3 §15.5).
func cmdHMAC(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	buffer, err := c.p.BoundedTPM2B(maxSequenceBuffer, 1)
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

// cmdHMACStart implements TPM2_HMAC_Start (Part 3 §17.2).
// Keep the inner and outer hash states separately so the sequence can be saved
// and resumed.
func cmdHMACStart(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	auth, err := c.p.BoundedTPM2B(maxDigestSize, 1)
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
