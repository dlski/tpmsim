package tpmsim

import (
	"bytes"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

const (
	// TPM2B_DATA and TPM2B_NAME are bounded by TPMT_HA and TPMU_NAME
	// respectively.
	maxAttestExtraData = 66
	maxAttestExtraName = 66
)

// attestExtraRead2B attributes size and truncation errors to the supplied
// parameter.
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

// Parse HMAC and ECDAA even for a NULL signer. A NULL signer can ignore a
// well-formed scheme. A real signer must support it.
func attestExtraParseScheme(r *wire.Reader, param int, families keyFamilies) (tpm2.TPMTSigScheme, error) {
	if r.Remaining() < 2 {
		return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCInsufficient, param)
	}
	alg := tpm2.TPMAlgID(r.U16())
	if alg == mldsa65.Algorithm && !families.mldsa {
		return tpm2.TPMTSigScheme{}, wire.ParamError(tpm2.TPMRCScheme, param)
	}
	switch alg {
	case tpm2.TPMAlgNull, mldsa65.Algorithm:
		return tpm2.TPMTSigScheme{Scheme: alg}, nil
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
func attestExtraResolveScheme(signer *object, in tpm2.TPMTSigScheme, param int) (attestationScheme, error) {
	if signer == nil {
		return attestationScheme{signature: signScheme{alg: tpm2.TPMAlgNull}}, nil
	}
	sc, err := attestScheme(signer.Public, in)
	if err != nil {
		if re, ok := err.(*wire.Error); ok && re.Code == wire.Format1(tpm2.TPMRCScheme, 1, 2) {
			return attestationScheme{}, wire.ParamError(tpm2.TPMRCScheme, param)
		}
		return attestationScheme{}, err
	}
	if _, ok := tpmalg.LookupHash(sc.dataHash); !ok {
		return attestationScheme{}, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported attestation hash algorithm")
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

// cmdCertifyCreation implements TPM2_CertifyCreation (Part 3 §18.3).
// The creation ticket must bind the supplied creationHash to the object's
// Name.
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
	inScheme, err := attestExtraParseScheme(c.p, 3, s.profile.families)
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
	out, err := s.signAttestation(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}

// cmdGetTime implements TPM2_GetTime (Part 3 §18.7).
// The endorsement hierarchy acts as privacy administrator.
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
	inScheme, err := attestExtraParseScheme(c.p, 2, s.profile.families)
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
	out, err := s.signAttestation(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	return nil, out, nil
}

// cmdMakeCredential implements TPM2_MakeCredential (Part 3 §12.6).
// The key's Name algorithm bounds the credential size.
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
	if err := checkDecryptKey(key, 1); err != nil {
		return nil, nil, err
	}
	nameSize := tpmalg.DigestSize(key.Public.NameAlg)
	if nameSize == 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: MakeCredential key has an unsupported name algorithm")
	}
	if len(credential) > nameSize {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	var idObject, encSecret []byte
	if key.Public.Type == mlkem768.Algorithm {
		p, e := key.kemPublic()
		if e != nil {
			return nil, nil, e
		}
		k, e := p.LabeledKey()
		if e != nil {
			return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
		}
		idObject, encSecret, err = tpm2.CreateCredential(s.cfg.rand, k, objectName, credential)
	} else {
		if err := checkLowRangeEK(key.Public); err != nil {
			return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
		}
		idObject, encSecret, err = MakeCredential(
			key.Public,
			tpm2.TPM2BName{Buffer: objectName},
			credential,
			s.cfg.rand,
		)
	}
	if err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: MakeCredential: %v", err)
	}
	var w wire.Writer
	w.TPM2B(idObject)
	w.TPM2B(encSecret)
	return nil, w.Bytes(), nil
}
