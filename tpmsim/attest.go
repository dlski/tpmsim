package tpmsim

import (
	"bytes"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// This file owns hashing, signing and attestation: TPM2_Hash, TPM2_Sign,
// TPM2_Quote and TPM2_Certify, and the TPMT_SIGNATURE / TPMS_ATTEST wire
// encoders they share. Scheme and hash selection live in sign.go.

// parseSigScheme reads a TPMT_SIG_SCHEME from the wire.
func parseSigScheme(r *wire.Reader) (tpm2.TPMTSigScheme, error) {
	alg := tpm2.TPMAlgID(r.U16())
	if r.Err() != nil {
		return tpm2.TPMTSigScheme{}, r.Err()
	}
	switch alg {
	case tpm2.TPMAlgNull:
		return tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, nil
	case tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA:
		hash := tpm2.TPMAlgID(r.U16())
		if r.Err() != nil {
			return tpm2.TPMTSigScheme{}, r.Err()
		}
		return tpm2.TPMTSigScheme{
			Scheme:  alg,
			Details: tpm2.NewTPMUSigScheme(alg, &tpm2.TPMSSchemeHash{HashAlg: hash}),
		}, nil
	}
	return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCScheme, 2)
}

// isSigningObject reports whether a public area may sign: the sign attribute
// set on an asymmetric key. A NULL object handle also signs (a null signature).
func isSigningObject(pub *tpm2.TPMTPublic) bool {
	if pub == nil {
		return true
	}
	if pub.Type == tpm2.TPMAlgSymCipher {
		return false
	}
	return pub.ObjectAttributes.SignEncrypt
}

// wSignature writes a TPMT_SIGNATURE.
func wSignature(w *wire.Writer, alg, hash tpm2.TPMAlgID, sig []byte) {
	w.U16(uint16(alg))
	switch alg {
	case tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS:
		w.U16(uint16(hash))
		w.TPM2B(sig)
	case tpm2.TPMAlgECDSA:
		w.U16(uint16(hash))
		half := len(sig) / 2
		w.TPM2B(sig[:half])
		w.TPM2B(sig[half:])
	}
}

// wAttest writes the common TPMS_ATTEST fields.
func (s *TPM) wAttest(w *wire.Writer, typ tpm2.TPMST, signer *object, extraData []byte) {
	// TPMS_ATTEST.qualifiedSigner identifies the signing key in its hierarchy.
	// The enrollment profile reports the unqualified Name.
	signerName := signer.Name
	if s.profile.platform {
		signerName = signer.QualifiedName
	}
	w.U32(uint32(tpm2.TPMGeneratedValue))
	w.U16(uint16(typ))
	w.TPM2B(signerName)
	w.TPM2B(extraData)
	s.writeClockInfo(w)
	w.U64(s.cfg.vendor.FirmwareVersion)
}

func (s *TPM) writeClockInfo(w *wire.Writer) {
	w.U64(s.device.clockMS)
	w.U32(s.device.resetCount)
	w.U32(s.device.restartCnt)
	if s.life.safe {
		w.U8(1)
	} else {
		w.U8(0)
	}
}

// attestScheme resolves and validates the signing scheme for an attestation
// command.
func attestScheme(pub *tpm2.TPMTPublic, in tpm2.TPMTSigScheme) (signScheme, error) {
	sc, ok := selectSignScheme(pub, in)
	if !ok || sc.hash == tpm2.TPMAlgNull {
		return signScheme{}, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	return sc, nil
}

// writeQuotePCRs writes TPMS_QUOTE_INFO using the hash chosen for the signature.
func (s *TPM) writeQuotePCRs(w *wire.Writer, sel tpm2.TPMLPCRSelection, hash tpm2.TPMAlgID) error {
	w.U32(uint32(len(sel.PCRSelections)))
	for _, one := range sel.PCRSelections {
		if s.startup.pcr.bank(one.Hash) == nil {
			return wire.ParamError(tpm2.TPMRCValue, 1)
		}
		w.U16(uint16(one.Hash))
		w.U8(uint8(len(one.PCRSelect)))
		w.Raw(one.PCRSelect)
	}
	w.TPM2B(s.startup.pcr.digestFor(sel, hash))
	return nil
}

// signAttestation hashes the marshalled attestation with the resolved scheme
// and signs it, returning the TPM2B_ATTEST and signature response.
func (s *TPM) signAttestation(obj *object, sc signScheme, attest []byte) ([]byte, error) {
	digest, err := attestDigest(sc.hash, attest)
	if err != nil {
		return nil, err
	}
	sig, err := signDigest(s.cfg.rand, obj.Priv, sc, digest)
	if err != nil {
		return nil, err
	}
	var out wire.Writer
	out.TPM2B(attest)
	wSignature(&out, sc.alg, sc.hash, sig)
	return out.Bytes(), nil
}

// cmdHash implements TPM2_Hash (Part 3 §15.4).
// Return the digest and its hierarchy-dependent validation ticket.
func cmdHash(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	data := append([]byte(nil), c.p.TPM2B()...)
	alg := tpm2.TPMAlgID(c.p.U16())
	hier := tpm2.TPMHandle(c.p.U32())
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	h, ok := tpmalg.LookupHash(alg)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	out := h.Digest(data)
	var w wire.Writer
	w.TPM2B(out)
	w.U16(uint16(tpm2.TPMSTHashCheck))
	if hier == tpm2.TPMRHNull || isGeneratedPrefix(data) {
		// A ticket would certify data that claims to be TPM-generated, so the
		// reference returns a null-hierarchy ticket with an empty digest.
		w.U32(uint32(tpm2.TPMRHNull))
		w.TPM2B(nil)
	} else {
		w.U32(uint32(hier))
		w.TPM2B(s.hashCheckTicket(hier, alg, out))
	}
	return nil, w.Bytes(), nil
}

// cmdSign implements TPM2_Sign (Part 3 §20.5).
// Validate the key, scheme, digest and any required ticket before signing.
func cmdSign(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if !isSigningObject(obj.Public) {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if obj.Public.ObjectAttributes.X509Sign {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	digest := append([]byte(nil), c.p.TPM2B()...)
	inScheme, err := parseSigScheme(c.p)
	if err != nil {
		return nil, nil, err
	}
	valTag := tpm2.TPMST(c.p.U16())
	valHier := tpm2.TPMHandle(c.p.U32())
	valDigest := append([]byte(nil), c.p.TPM2B()...)
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	// The reference's TPMT_TK_HASHCHECK unmarshaller rejects any other tag.
	if valTag != tpm2.TPMSTHashCheck {
		return nil, nil, wire.ParamError(tpm2.TPMRCTag, 3)
	}
	sc, ok := selectSignScheme(obj.Public, inScheme)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	if len(valDigest) != 0 || obj.Public.ObjectAttributes.Restricted {
		want := s.hashCheckTicket(valHier, sc.hash, digest)
		if !bytes.Equal(want, valDigest) {
			return nil, nil, wire.ParamError(tpm2.TPMRCTicket, 3)
		}
	} else if len(digest) != tpmalg.DigestSize(sc.hash) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	sig, err := signDigest(s.cfg.rand, obj.Priv, sc, digest)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	wSignature(&w, sc.alg, sc.hash, sig)
	return nil, w.Bytes(), nil
}

// cmdQuote implements TPM2_Quote (Part 3 §18.4): validate the signing key,
// parse the qualifying data, scheme and PCR selection, then attest the current
// PCR values under the resolved signing scheme.
func cmdQuote(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if !isSigningObject(obj.Public) {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	qualifying := append([]byte(nil), c.p.TPM2B()...)
	inScheme, err := parseSigScheme(c.p)
	if err != nil {
		return nil, nil, err
	}
	sel, err := wire.ParsePCRSelection(c.p, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	// Resolve the scheme once; both the PCR digest and the signature use it.
	sc, err := attestScheme(obj.Public, inScheme)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	s.wAttest(&w, tpm2.TPMSTAttestQuote, obj, qualifying)
	if err := s.writeQuotePCRs(&w, sel, sc.hash); err != nil {
		return nil, nil, err
	}
	out, err := s.signAttestation(obj, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}

// cmdCertify implements TPM2_Certify (Part 3 §18.2): validate the certified
// object and signing key, marshal the certify attestation, then sign it under
// the signer's resolved scheme.
func cmdCertify(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	signer, err := s.objectAt(c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	if !isSigningObject(signer.Public) {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 2)
	}
	qualifying := append([]byte(nil), c.p.TPM2B()...)
	inScheme, err := parseSigScheme(c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sc, err := attestScheme(signer.Public, inScheme)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	s.wAttest(&w, tpm2.TPMSTAttestCertify, signer, qualifying)
	w.TPM2B(obj.Name)
	w.TPM2B(obj.QualifiedName)
	out, err := s.signAttestation(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}
