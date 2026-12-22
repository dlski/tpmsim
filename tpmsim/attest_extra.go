package tpmsim

import (
	"bytes"

	"example.org/tpmsim/internal/wire"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// This file owns the platform-only attestation and credential commands added
// beyond the original enrollment profile: TPM2_CertifyCreation, TPM2_GetTime
// and TPM2_MakeCredential. They reuse the shared attestation envelope and
// signer, the creation ticket helper and the software credential helper.

const (
	// TPM2B_DATA holds a TPMT_HA-sized buffer, and TPM2B_NAME holds a
	// TPMU_NAME-sized buffer. Both caps follow the reference unmarshallers.
	maxAttestExtraData = 66
	maxAttestExtraName = 66
)

// attestExtraRead2B reads a TPM2B with the reference's maximum size and wraps
// truncation or oversize in the parameter index of the field.
func attestExtraRead2B(r *wire.Reader, limit, param int) ([]byte, error) {
	if r.Remaining() < 2 {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	n := int(r.U16())
	if n > limit {
		return nil, wire.ParamError(tpm2.TPMRCSize, param)
	}
	if r.Remaining() < n {
		return nil, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	return append([]byte(nil), r.Take(n)...), nil
}

// attestExtraParseScheme reads a TPMT_SIG_SCHEME at param. It accepts the
// HMAC and ECDAA selectors that the reference unmarshaller knows about so a
// NULL sign handle can ignore a valid but unsupported requested scheme; a
// real signer then resolves or refuses that scheme explicitly.
func attestExtraParseScheme(r *wire.Reader, param int) (tpm2.TPMTSigScheme, error) {
	if r.Remaining() < 2 {
		return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	alg := tpm2.TPMAlgID(r.U16())
	switch alg {
	case tpm2.TPMAlgNull:
		return tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, nil
	case tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA:
		if r.Remaining() < 2 {
			return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCInsufficient, param)
		}
		hash := tpm2.TPMAlgID(r.U16())
		return tpm2.TPMTSigScheme{
			Scheme:  alg,
			Details: tpm2.NewTPMUSigScheme(alg, &tpm2.TPMSSchemeHash{HashAlg: hash}),
		}, nil
	case tpm2.TPMAlgHMAC:
		if r.Remaining() < 2 {
			return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCInsufficient, param)
		}
		hash := tpm2.TPMAlgID(r.U16())
		return tpm2.TPMTSigScheme{
			Scheme:  alg,
			Details: tpm2.NewTPMUSigScheme(alg, &tpm2.TPMSSchemeHMAC{HashAlg: hash}),
		}, nil
	case tpm2.TPMAlgECDAA:
		if r.Remaining() < 4 {
			return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCInsufficient, param)
		}
		hash := tpm2.TPMAlgID(r.U16())
		count := r.U16()
		return tpm2.TPMTSigScheme{
			Scheme: alg,
			Details: tpm2.NewTPMUSigScheme(alg, &tpm2.TPMSSchemeECDAA{
				HashAlg: hash,
				Count:   count,
			}),
		}, nil
	default:
		return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCScheme, param)
	}
}

// attestExtraReadCreationTicket reads a TPMT_TK_CREATION at parameter 4 and
// enforces the creation tag and the hierarchy choices of the reference
// unmarshaller.
func attestExtraReadCreationTicket(r *wire.Reader) (tpm2.TPMTTKCreation, error) {
	var tk tpm2.TPMTTKCreation
	if r.Remaining() < 2 {
		return tk, wire.ParamError(tpm2.TPMRCInsufficient, 4)
	}
	tk.Tag = tpm2.TPMST(r.U16())
	if tk.Tag != tpm2.TPMSTCreation {
		return tk, wire.ParamError(tpm2.TPMRCTag, 4)
	}
	if r.Remaining() < 4 {
		return tk, wire.ParamError(tpm2.TPMRCInsufficient, 4)
	}
	h := tpm2.TPMHandle(r.U32())
	switch h {
	case tpm2.TPMRHOwner, tpm2.TPMRHPlatform, tpm2.TPMRHEndorsement, tpm2.TPMRHNull:
	default:
		return tk, wire.ParamError(tpm2.TPMRCValue, 4)
	}
	tk.Hierarchy = tpm2.TPMIRHHierarchy(h)
	digest, err := attestExtraRead2B(r, maxDigestSize, 4)
	if err != nil {
		return tk, err
	}
	tk.Digest = tpm2.TPM2BDigest{Buffer: digest}
	return tk, nil
}

// attestExtraObject resolves a non-null object handle at a handle index.
// TPMI_DH_OBJECT rejects any non-object handle with TPM_RC_VALUE.
func attestExtraObject(s *TPM, h tpm2.TPMHandle, param int) (*object, error) {
	if h>>24 != 0x80 && h>>24 != 0x81 {
		return nil, wire.HandleError(tpm2.TPMRCValue, param)
	}
	return s.objectAt(h, param)
}

// attestExtraSigner resolves a signing handle. TPM_RH_NULL is valid and is
// returned as a nil object; any other handle must name a signing object.
func attestExtraSigner(s *TPM, h tpm2.TPMHandle, param int) (*object, error) {
	if h == tpm2.TPMRHNull {
		return nil, nil
	}
	obj, err := attestExtraObject(s, h, param)
	if err != nil {
		return nil, err
	}
	if !isSigningObject(obj.Public) {
		return nil, wire.HandleError(tpm2.TPMRCKey, param)
	}
	return obj, nil
}

// attestExtraResolveScheme resolves a signer's scheme at its parameter index.
// A NULL signer forces TPM_ALG_NULL regardless of the requested scheme. A
// real signer must resolve to a hash this TPM implements.
func attestExtraResolveScheme(signer *object, in tpm2.TPMTSigScheme, param int) (signScheme, error) {
	if signer == nil {
		return signScheme{alg: tpm2.TPMAlgNull, hash: tpm2.TPMAlgNull}, nil
	}
	sc, err := attestScheme(signer.Public, in)
	if err != nil {
		if re, ok := err.(*wire.Error); ok && re.Code == wire.Format1(tpm2.TPMRCScheme, 1, 2) {
			return signScheme{}, wire.ParamError(tpm2.TPMRCScheme, param)
		}
		return signScheme{}, err
	}
	if _, ok := tpmalg.LookupHash(sc.hash); !ok {
		return signScheme{}, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported attestation hash algorithm")
	}
	return sc, nil
}

// attestExtraCommon writes the common TPMS_ATTEST fields. A real signer uses
// the shared envelope; a NULL signer identifies itself by the four-byte
// TPM_RH_NULL handle.
func (s *TPM) attestExtraCommon(w *wire.Writer, typ tpm2.TPMST, signer *object, extraData []byte) {
	if signer != nil {
		s.wAttest(w, typ, signer, extraData)
		return
	}
	w.U32(uint32(tpm2.TPMGeneratedValue))
	w.U16(uint16(typ))
	w.TPM2B(handleName(tpm2.TPMRHNull))
	w.TPM2B(extraData)
	s.writeClockInfo(w)
	w.U64(s.cfg.vendor.FirmwareVersion)
}

// attestExtraSign wraps the marshalled attestation and signs it with the
// shared attestation signer. A NULL signer emits TPM_ALG_NULL with no details.
func (s *TPM) attestExtraSign(signer *object, sc signScheme, attest []byte) ([]byte, error) {
	if signer != nil {
		return s.signAttestation(signer, sc, attest)
	}
	var out wire.Writer
	out.TPM2B(attest)
	wSignature(&out, tpm2.TPMAlgNull, tpm2.TPMAlgNull, nil)
	return out.Bytes(), nil
}

// cmdCertifyCreation implements TPM2_CertifyCreation (Part 3 §18.3).
// Validate the signing handle and scheme, verify the creation ticket over the
// certified object's Name and the supplied creationHash, then attest the
// object Name and creationHash.
func cmdCertifyCreation(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	certified, err := attestExtraObject(s, c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	signer, err := attestExtraSigner(s, c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	qualifying, err := attestExtraRead2B(c.p, maxAttestExtraData, 1)
	if err != nil {
		return nil, nil, err
	}
	creationHash, err := attestExtraRead2B(c.p, maxDigestSize, 2)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := attestExtraParseScheme(c.p, 3)
	if err != nil {
		return nil, nil, err
	}
	ticket, err := attestExtraReadCreationTicket(c.p)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sc, err := attestExtraResolveScheme(signer, inScheme, 3)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(s.creationTicket(ticket.Hierarchy, certified.Name, creationHash), ticket.Digest.Buffer) {
		return nil, nil, wire.ParamError(tpm2.TPMRCTicket, 4)
	}
	var w wire.Writer
	s.attestExtraCommon(&w, tpm2.TPMSTAttestCreation, signer, qualifying)
	w.TPM2B(certified.Name)
	w.TPM2B(creationHash)
	out, err := s.attestExtraSign(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}

// cmdGetTime implements TPM2_GetTime (Part 3 §18.7).
// The privacy administrator is the endorsement hierarchy. Validate the signing
// handle and scheme, then attest the elapsed power-on time, clock information
// and firmware version.
func cmdGetTime(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.handles[0] != tpm2.TPMRHEndorsement {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	signer, err := attestExtraSigner(s, c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}
	qualifying, err := attestExtraRead2B(c.p, maxAttestExtraData, 1)
	if err != nil {
		return nil, nil, err
	}
	inScheme, err := attestExtraParseScheme(c.p, 2)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sc, err := attestExtraResolveScheme(signer, inScheme, 2)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	s.attestExtraCommon(&w, tpm2.TPMSTAttestTime, signer, qualifying)
	w.U64(s.life.elapsedMS)
	s.writeClockInfo(&w)
	w.U64(s.cfg.vendor.FirmwareVersion)
	out, err := s.attestExtraSign(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}

// cmdMakeCredential implements TPM2_MakeCredential (Part 3 §12.6).
// The loaded handle must be an asymmetric restricted decryption key and the
// credential may not exceed its Name digest, then the software credential
// helper produces the ID object and encrypted secret.
func cmdMakeCredential(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	key, err := attestExtraObject(s, c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	credential, err := attestExtraRead2B(c.p, maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	objectName, err := attestExtraRead2B(c.p, maxAttestExtraName, 2)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if (key.Public.Type != tpm2.TPMAlgRSA && key.Public.Type != tpm2.TPMAlgECC) ||
		!key.Public.ObjectAttributes.Decrypt || !key.Public.ObjectAttributes.Restricted {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	nameSize := tpmalg.DigestSize(key.Public.NameAlg)
	if nameSize == 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: MakeCredential key has an unsupported name algorithm")
	}
	if len(credential) > nameSize {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if err := checkLowRangeEK(key.Public); err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	idObject, encSecret, err := MakeCredential(
		key.Public,
		tpm2.TPM2BName{Buffer: objectName},
		credential,
		s.cfg.rand,
	)
	if err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: MakeCredential: %v", err)
	}
	var w wire.Writer
	w.TPM2B(idObject)
	w.TPM2B(encSecret)
	return nil, w.Bytes(), nil
}
