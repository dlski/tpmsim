package tpmsim

import (
	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

func parseSigScheme(r *wire.Reader, families keyFamilies) (tpm2.TPMTSigScheme, error) {
	alg := tpm2.TPMAlgID(r.U16())
	if r.Err() != nil {
		return tpm2.TPMTSigScheme{}, r.Err()
	}
	if alg == mldsa65.Algorithm && !families.mldsa {
		return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	switch alg {
	case tpm2.TPMAlgNull, mldsa65.Algorithm:
		return tpm2.TPMTSigScheme{Scheme: alg}, nil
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

func wSignature(w *wire.Writer, alg, hash tpm2.TPMAlgID, sig []byte) {
	w.U16(uint16(alg))
	switch alg {
	case mldsa65.Algorithm:
		w.TPM2B(sig)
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

// dataHash covers the selected PCR or NV data inside TPMS_ATTEST.
// signature describes how to sign the complete marshalled statement.
type attestationScheme struct {
	dataHash  tpm2.TPMAlgID
	signature signScheme
}

func attestScheme(pub *tpm2.TPMTPublic, in tpm2.TPMTSigScheme, param int) (attestationScheme, error) {
	if pub.Type == mldsa65.Algorithm {
		if (in.Scheme != tpm2.TPMAlgNull && in.Scheme != mldsa65.Algorithm) || tpmalg.DigestSize(pub.NameAlg) == 0 {
			return attestationScheme{}, wire.ParamError(tpm2.TPMRCScheme, param)
		}
		// Library v185 errata §§2.6–2.7 use nameAlg for PCR and NV digests.
		return attestationScheme{dataHash: pub.NameAlg, signature: signScheme{alg: mldsa65.Algorithm, hash: tpm2.TPMAlgNull}}, nil
	}
	sc, ok := selectSignScheme(pub, in)
	if !ok || sc.hash == tpm2.TPMAlgNull {
		return attestationScheme{}, wire.ParamError(tpm2.TPMRCScheme, param)
	}
	return attestationScheme{dataHash: sc.hash, signature: sc}, nil
}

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

func (s *TPM) signAttestation(obj *object, sc attestationScheme, attest []byte) ([]byte, error) {
	var sig []byte
	if obj != nil {
		var err error
		sig, err = signMessage(s.cfg.rand, obj.Priv, sc.signature, attest)
		if err != nil {
			return nil, err
		}
	}
	return marshalAttestation(attest, sc.signature, sig), nil
}

func marshalAttestation(attest []byte, scheme signScheme, sig []byte) []byte {
	var out wire.Writer
	out.TPM2B(attest)
	wSignature(&out, scheme.alg, scheme.hash, sig)
	return out.Bytes()
}

// cmdHash implements TPM2_Hash (Part 3 §15.4).
func cmdHash(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	data, err := c.p.BoundedTPM2B(maxInputBuffer, 1)
	if err != nil {
		return nil, nil, err
	}
	alg := tpm2.TPMAlgID(c.p.U16())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	h, ok := tpmalg.LookupHash(alg)
	if !ok {
		// Enrollment retains VALUE for an unsupported algorithm.
		if s.profile.platform {
			return nil, nil, wire.ParamError(tpm2.TPMRCHash, 2)
		}
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	hier := c.p.Handle()
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if !wire.IsBaseHierarchy(hier) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	out := h.Digest(data)
	var w wire.Writer
	w.TPM2B(out)
	if isGeneratedPrefix(data) {
		hier = tpm2.TPMRHNull
	}
	s.writeHashCheck(&w, hier, alg, out)
	return nil, w.Bytes(), nil
}

// cmdSign implements TPM2_Sign (Part 3 §20.5).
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
	digest, err := c.p.BoundedTPM2B(maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := parseSigScheme(c.p, s.profile.families)
	if err != nil {
		return nil, nil, err
	}
	valTag := tpm2.TPMST(c.p.U16())
	valHier := tpm2.TPMHandle(c.p.U32())
	valDigest, err := c.p.BoundedTPM2B(maxDigestSize, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if valTag != tpm2.TPMSTHashCheck {
		return nil, nil, wire.ParamError(tpm2.TPMRCTag, 3)
	}
	sc, ok := selectSignScheme(obj.Public, inScheme)
	if !ok {
		return nil, nil, wire.ParamError(tpm2.TPMRCScheme, 2)
	}
	if !wire.IsBaseHierarchy(valHier) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	if len(valDigest) != 0 || obj.Public.ObjectAttributes.Restricted {
		if !s.validHashCheck(valHier, sc.hash, digest, valDigest) {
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

// cmdQuote implements TPM2_Quote (Part 3 §18.4).
func cmdQuote(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if !isSigningObject(obj.Public) {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	qualifying, err := c.p.BoundedTPM2B(maxQualifyingData, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := parseSigScheme(c.p, s.profile.families)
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
	sc, err := attestScheme(obj.Public, inScheme, 2)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	s.wAttest(&w, tpm2.TPMSTAttestQuote, obj, qualifying)
	if err := s.writeQuotePCRs(&w, sel, sc.dataHash); err != nil {
		return nil, nil, err
	}
	out, err := s.signAttestation(obj, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}

// cmdCertify implements TPM2_Certify (Part 3 §18.2).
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
	qualifying, err := c.p.BoundedTPM2B(maxQualifyingData, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := parseSigScheme(c.p, s.profile.families)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sc, err := attestScheme(signer.Public, inScheme, 2)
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
