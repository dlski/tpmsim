package tpmsim

import (
	"bytes"

	"example.org/tpmsim/internal/wire"

	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"math/big"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// maxExternalRSABytes is the largest RSA modulus the reference accepts in a signature.
const maxExternalRSABytes = 512

// maxExternalNameBytes is the largest TPM2B_NAME: a two-byte algorithm plus the
// largest digest this TPM supports.
const maxExternalNameBytes = 2 + maxDigestSize

// readExternalB2Max reads one TPM2B field with the reference's maximum length
// check for that field. The parameter index is used for the SIZE error.
func readExternalB2Max(r *wire.Reader, max, param int) ([]byte, error) {
	n := int(r.U16())
	if r.Err() != nil {
		return nil, r.Err()
	}
	if n > max {
		return nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	b := r.Take(n)
	if r.Err() != nil {
		return nil, r.Err()
	}
	return append([]byte(nil), b...), nil
}

// isExternalHierarchy accepts the hierarchy handles a public external object
// may be associated with.
func isExternalHierarchy(h tpm2.TPMHandle) bool {
	switch h {
	case tpm2.TPMRHOwner, tpm2.TPMRHPlatform, tpm2.TPMRHEndorsement, tpm2.TPMRHNull:
		return true
	}
	return false
}

// externalECCCurve maps a supported TPM curve to its ECDH implementation and
// coordinate size.
func externalECCCurve(id tpm2.TPMECCCurve) (ecdh.Curve, int, bool) {
	switch id {
	case tpm2.TPMECCNistP256:
		return ecdh.P256(), 32, true
	case tpm2.TPMECCNistP384:
		return ecdh.P384(), 48, true
	case tpm2.TPMECCNistP521:
		return ecdh.P521(), 66, true
	}
	return nil, 0, false
}

// validateExternalPublic checks a public-only external key using the same
// scheme and key checks as the reference, restricted to the algorithms this
// simulator implements.
func validateExternalPublic(pub *tpm2.TPMTPublic) error {
	if pub == nil {
		return wire.ParamError(tpm2.TPMRCValue, 2)
	}
	if pub.Type != tpm2.TPMAlgRSA && pub.Type != tpm2.TPMAlgECC {
		return wire.ParamError(tpm2.TPMRCType, 2)
	}
	if _, ok := tpmalg.LookupHash(pub.NameAlg); !ok {
		return wire.ParamError(tpm2.TPMRCHash, 2)
	}
	if n := len(pub.AuthPolicy.Buffer); n != 0 && n != tpmalg.DigestSize(pub.NameAlg) {
		return wire.ParamError(tpm2.TPMRCSize, 2)
	}
	if err := schemeChecks(pub, 2); err != nil {
		return err
	}

	// Reject signing schemes this simulator cannot parse or verify, and hashes
	// it does not implement, instead of accepting a template it cannot use.
	scheme, hash, _ := asymScheme(pub)
	if scheme != tpm2.TPMAlgNull && isSignScheme(pub.Type, scheme) {
		if pub.Type == tpm2.TPMAlgECC && scheme != tpm2.TPMAlgECDSA {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		if _, ok := tpmalg.LookupHash(hash); !ok {
			return wire.ParamError(tpm2.TPMRCHash, 2)
		}
	}

	switch pub.Type {
	case tpm2.TPMAlgRSA:
		p, err := pub.Parameters.RSADetail()
		if err != nil {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		switch int(p.KeyBits) {
		case 2048, 3072, 4096:
		default:
			return wire.ParamError(tpm2.TPMRCValue, 2)
		}
		u, err := pub.Unique.RSA()
		if err != nil {
			return wire.ParamError(tpm2.TPMRCKey, 2)
		}
		if len(u.Buffer) != int(p.KeyBits)/8 || len(u.Buffer) == 0 || u.Buffer[0] < 0x80 {
			return wire.ParamError(tpm2.TPMRCKey, 2)
		}
		if p.Exponent != 0 && p.Exponent < 7 {
			return wire.ParamError(tpm2.TPMRCValue, 2)
		}
	case tpm2.TPMAlgECC:
		p, err := pub.Parameters.ECCDetail()
		if err != nil {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		curve, size, ok := externalECCCurve(p.CurveID)
		if !ok {
			return wire.ParamError(tpm2.TPMRCCurve, 2)
		}
		u, err := pub.Unique.ECC()
		if err != nil {
			return wire.ParamError(tpm2.TPMRCKey, 2)
		}
		if len(u.X.Buffer) != size || len(u.Y.Buffer) != size {
			return wire.ParamError(tpm2.TPMRCKey, 2)
		}
		point := make([]byte, 1+2*size)
		point[0] = 4
		copy(point[1:1+size], u.X.Buffer)
		copy(point[1+size:], u.Y.Buffer)
		if _, err := curve.NewPublicKey(point); err != nil {
			return wire.ParamError(tpm2.TPMRCECCPoint, 2)
		}
	}
	return nil
}

// cmdLoadExternal implements TPM2_LoadExternal (Part 3 §12.3).
// Read the public-only input, validate the public key, then allocate a transient
// handle whose Name is the TPM Name of that public area.
func cmdLoadExternal(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	inPrivate := append([]byte(nil), c.p.TPM2B()...)
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	pub, err := c.p.Public()
	if err != nil {
		return nil, nil, err
	}
	hier := tpm2.TPMHandle(c.p.U32())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing LoadExternal parameters")
	}
	if !isExternalHierarchy(hier) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}

	// The reference reserves a slot before checking the rest of the command.
	handle, ok := s.startup.objects.allocate(s.cfg.maxObjects)
	if !ok {
		return nil, nil, wire.Errorf(tpm2.TPMRCObjectMemory, "tpmsim: no transient object slots")
	}
	if len(inPrivate) != 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	obj, err := externalObject(pub, hier)
	if err != nil {
		return nil, nil, err
	}
	s.installTransient(handle, obj)
	var w wire.Writer
	w.U32(uint32(obj.Handle))
	w.TPM2B(obj.Name)
	return w.Bytes()[:4], w.Bytes()[4:], nil
}

// externalObject constructs the same public-only resource for LoadExternal
// and ContextLoad. Its Qualified Name is the Name of the public area.
func externalObject(pub *tpm2.TPMTPublic, hierarchy tpm2.TPMHandle) (*object, error) {
	if err := validateExternalPublic(pub); err != nil {
		return nil, err
	}
	name, err := objectName(pub)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: naming external object: %v", err)
	}
	return &object{
		external: true, clearOnStart: pub.ObjectAttributes.STClear,
		Hierarchy: hierarchy, Public: pub, Area: tpm2.Marshal(*pub),
		Name: name, QualifiedName: bytes.Clone(name),
	}, nil
}

// parsedExternalSignature is one verified-shape TPMT_SIGNATURE. Only the
// asymmetric schemes this simulator implements are accepted.
type parsedExternalSignature struct {
	alg    tpm2.TPMAlgID
	hash   tpm2.TPMAlgID
	rsaSig []byte
	r, s   []byte
}

// parseExternalSignature reads a TPMT_SIGNATURE for TPM2_VerifySignature.
func parseExternalSignature(r *wire.Reader) (parsedExternalSignature, error) {
	var out parsedExternalSignature
	alg := tpm2.TPMAlgID(r.U16())
	if r.Err() != nil {
		return out, r.Err()
	}
	switch alg {
	case tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS:
		hash := tpm2.TPMAlgID(r.U16())
		if r.Err() != nil {
			return out, r.Err()
		}
		if _, ok := tpmalg.LookupHash(hash); !ok {
			return out, wire.ParamError(tpm2.TPMRCHash, 2)
		}
		sig, err := readExternalB2Max(r, maxExternalRSABytes, 2)
		if err != nil {
			return out, err
		}
		out.alg, out.hash, out.rsaSig = alg, hash, sig
		return out, nil
	case tpm2.TPMAlgECDSA:
		hash := tpm2.TPMAlgID(r.U16())
		if r.Err() != nil {
			return out, r.Err()
		}
		if _, ok := tpmalg.LookupHash(hash); !ok {
			return out, wire.ParamError(tpm2.TPMRCHash, 2)
		}
		sigR, err := readExternalB2Max(r, maxECCKeyBytes, 2)
		if err != nil {
			return out, err
		}
		sigS, err := readExternalB2Max(r, maxECCKeyBytes, 2)
		if err != nil {
			return out, err
		}
		out.alg, out.hash, out.r, out.s = alg, hash, sigR, sigS
		return out, nil
	default:
		// TPMI_ALG_SIG_SCHEME does not accept TPM_ALG_NULL in a signature.
		return out, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
}

// verifySignatureWithPublic checks sig over digest with the public area's key.
// VerifySignature uses the signature's own scheme, not the key's default scheme.
func verifySignatureWithPublic(pub *tpm2.TPMTPublic, digest []byte, sig parsedExternalSignature) error {
	switch pub.Type {
	case tpm2.TPMAlgRSA:
		if sig.alg != tpm2.TPMAlgRSASSA && sig.alg != tpm2.TPMAlgRSAPSS {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		p, err := pub.Parameters.RSADetail()
		if err != nil {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		u, err := pub.Unique.RSA()
		if err != nil {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		h, ok := tpmalg.CryptoHash(sig.hash)
		if !ok {
			return wire.ParamError(tpm2.TPMRCHash, 2)
		}
		if len(digest) != h.Size() || len(sig.rsaSig) != len(u.Buffer) {
			return wire.ParamError(tpm2.TPMRCSignature, 2)
		}
		e := int(p.Exponent)
		if e == 0 {
			e = 65537
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(u.Buffer), E: e}
		if sig.alg == tpm2.TPMAlgRSASSA {
			err = rsa.VerifyPKCS1v15(key, h, digest, sig.rsaSig)
		} else {
			// The reference accepts any salt length in PSS verification.
			err = rsa.VerifyPSS(key, h, digest, sig.rsaSig, &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthAuto, Hash: h,
			})
		}
		if err != nil {
			return wire.ParamError(tpm2.TPMRCSignature, 2)
		}
		return nil
	case tpm2.TPMAlgECC:
		if sig.alg != tpm2.TPMAlgECDSA {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		k, err := tpm2.Pub(*pub)
		if err != nil {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		key, ok := k.(*ecdsa.PublicKey)
		if !ok {
			return wire.ParamError(tpm2.TPMRCScheme, 2)
		}
		r := new(big.Int).SetBytes(sig.r)
		s := new(big.Int).SetBytes(sig.s)
		n := key.Curve.Params().N
		if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
			return wire.ParamError(tpm2.TPMRCSignature, 2)
		}
		if !ecdsa.Verify(key, digest, r, s) {
			return wire.ParamError(tpm2.TPMRCSignature, 2)
		}
		return nil
	default:
		return wire.ParamError(tpm2.TPMRCScheme, 2)
	}
}

// cmdVerifySignature implements TPM2_VerifySignature (Part 3 §20.2).
// Check the signing attribute, verify the signature, then issue a verified
// ticket tied to the key's hierarchy and Name.
func cmdVerifySignature(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	digest, err := readExternalB2Max(c.p, maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	sig, err := parseExternalSignature(c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if !obj.Public.ObjectAttributes.SignEncrypt {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	if err := verifySignatureWithPublic(obj.Public, digest, sig); err != nil {
		return nil, nil, err
	}

	hier := obj.Hierarchy
	var ticket []byte
	if hier == tpm2.TPMRHNull || obj.Public.NameAlg == tpm2.TPMAlgNull {
		ticket = nil
	} else {
		ticket = s.verifiedTicket(hier, digest, obj.Name)
	}
	var w wire.Writer
	w.U16(uint16(tpm2.TPMSTVerified))
	w.U32(uint32(hier))
	w.TPM2B(ticket)
	return nil, w.Bytes(), nil
}

// verifiedTicket computes a TPMT_TK_VERIFIED digest, following the reference's
// TicketComputeVerified:
//
//	HMAC_SHA512(proof, TPM_ST_VERIFIED || digest || keyName)
func (s *TPM) verifiedTicket(h tpm2.TPMHandle, digest, name []byte) []byte {
	mac := hmac.New(sha512.New, s.hierarchyProof(h))
	mac.Write([]byte{0x80, 0x22}) // TPM_ST_VERIFIED
	mac.Write(digest)
	mac.Write(name)
	return mac.Sum(nil)
}

// cmdPolicyAuthorize implements TPM2_PolicyAuthorize (Part 3 §23.16).
// Validate the signing key's Name even for trial sessions; a real session also
// checks the approved policy and its verified ticket. Then replace the digest
// with the keySign/policyRef authorizing digest.
func cmdPolicyAuthorize(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ps, err := policySession(s, c.handles[0])
	if err != nil {
		return nil, nil, err
	}
	approvedPolicy, err := policySecretB2(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	policyRef, err := policySecretB2(c.p, 2)
	if err != nil {
		return nil, nil, err
	}
	keySign, err := readExternalB2Max(c.p, maxExternalNameBytes, 3)
	if err != nil {
		return nil, nil, err
	}
	tag := tpm2.TPMST(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if tag != tpm2.TPMSTVerified {
		return nil, nil, wire.ParamError(tpm2.TPMRCTag, 4)
	}
	ticketHier := tpm2.TPMHandle(c.p.U32())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if !isExternalHierarchy(ticketHier) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 4)
	}
	ticketDigest, err := readExternalB2Max(c.p, maxDigestSize, 4)
	if err != nil {
		return nil, nil, err
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing data after PolicyAuthorize parameters")
	}

	// The Name of keySign determines both the ticket hash and its validity,
	// even when the session is a trial session.
	if len(keySign) < 2 {
		return nil, nil, wire.ParamError(tpm2.TPMRCHash, 3)
	}
	keyHashAlg := tpm2.TPMAlgID(binary.BigEndian.Uint16(keySign[:2]))
	h, ok := tpmalg.LookupHash(keyHashAlg)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCHash, 3)
	}
	if len(keySign) != 2+h.Size() {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}

	if ps.Type == tpm2.TPMSEPolicy {
		if !bytes.Equal(ps.Digest, approvedPolicy) {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
		}
		// aHash := H_keySign(approvedPolicy || policyRef); the ticket binds
		// aHash to keySign under the ticket's hierarchy.
		authHash := h.Digest(concat(approvedPolicy, policyRef))
		want := s.verifiedTicket(ticketHier, authHash, keySign)
		if !bytes.Equal(ticketDigest, want) {
			return nil, nil, wire.ParamError(tpm2.TPMRCValue, 4)
		}
	}

	// PolicyAuthorize replaces the previous digest instead of extending it:
	// state = H(H(0 || TPM_CC_PolicyAuthorize || keySign) || policyRef).
	zero := make([]byte, tpmalg.DigestSize(ps.Hash))
	next := tpmalg.Digest(ps.Hash, concat(zero, policyCC(tpm2.TPMCCPolicyAuthorize), keySign))
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	next = tpmalg.Digest(ps.Hash, concat(next, policyRef))
	if next == nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported session hash algorithm")
	}
	ps.Digest = next
	s.obs.tracePolicyDigest(ps)
	return nil, nil, nil
}
