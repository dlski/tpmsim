package tpmsim

import (
	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

// The v185 digest commands take their signing scheme exclusively from the key.
func fixedDigestScheme(pub *tpm2.TPMTPublic) (signScheme, error) {
	if !isSigningObject(pub) {
		return signScheme{}, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if pub.Type == mldsa65.Algorithm {
		return signScheme{}, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	alg, hash, _ := asymScheme(pub)
	switch alg {
	case tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA:
	default:
		return signScheme{}, wire.HandleError(tpm2.TPMRCScheme, 1)
	}
	if tpmalg.DigestSize(hash) == 0 {
		return signScheme{}, wire.HandleError(tpm2.TPMRCScheme, 1)
	}
	return signScheme{alg: alg, hash: hash}, nil
}

// RSA and ECDSA use an empty TPM2B_SIGNATURE_CTX (Part 2 §11.3.8).
func readDigestInput(r *wire.Reader, scheme signScheme) ([]byte, error) {
	size := tpmalg.DigestSize(scheme.hash)
	if _, err := r.BoundedTPM2B(0, 1); err != nil {
		return nil, err
	}
	sum, err := r.BoundedTPM2B(size, 2)
	if err != nil {
		return nil, err
	}
	if len(sum) != size {
		return nil, wire.ParamError(tpm2.TPMRCSize, 2)
	}
	return sum, nil
}

// cmdVerifyDigestSignature implements TPM2_VerifyDigestSignature (Part 3 §20.4).
func cmdVerifyDigestSignature(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	sc, err := fixedDigestScheme(obj.Public)
	if err != nil {
		return nil, nil, err
	}
	sum, err := readDigestInput(c.p, sc)
	if err != nil {
		return nil, nil, err
	}
	sig, err := parseExternalSignature(c.p, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if sc.alg != sig.alg || sc.hash != sig.hash {
		return nil, nil, wire.ParamError(tpm2.TPMRCScheme, 3)
	}
	if err := verifySignatureWithPublic(obj.Public, sum, sig, 3); err != nil {
		return nil, nil, err
	}

	hier := obj.Hierarchy
	var mac []byte
	if hier == tpm2.TPMRHNull || obj.Public.NameAlg == tpm2.TPMAlgNull {
		hier = tpm2.TPMRHNull
	} else {
		mac = s.ticketProof(hier).verificationMAC(wire.STDigestVerified, sum, obj.Name, sc.hash)
	}
	var w wire.Writer
	w.U16(uint16(wire.STDigestVerified))
	w.U32(uint32(hier))
	if hier != tpm2.TPMRHNull {
		w.U16(uint16(sc.hash))
	}
	w.TPM2B(mac)
	return nil, w.Bytes(), nil
}

// cmdSignDigest implements TPM2_SignDigest (Part 3 §20.7).
func cmdSignDigest(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if obj.Public.ObjectAttributes.X509Sign {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	sc, err := fixedDigestScheme(obj.Public)
	if err != nil {
		return nil, nil, err
	}
	sum, err := readDigestInput(c.p, sc)
	if err != nil {
		return nil, nil, err
	}
	tag := tpm2.TPMST(c.p.U16())
	hier := c.p.Handle()
	mac, err := c.p.BoundedTPM2B(maxDigestSize, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if tag != tpm2.TPMSTHashCheck {
		return nil, nil, wire.ParamError(tpm2.TPMRCTag, 3)
	}
	if !wire.IsBaseHierarchy(hier) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	if obj.Public.ObjectAttributes.Restricted || len(mac) != 0 {
		if !s.validHashCheck(hier, sc.hash, sum, mac) {
			return nil, nil, wire.ParamError(tpm2.TPMRCTicket, 3)
		}
	}
	sig, err := signDigest(s.cfg.rand, obj.Priv, sc, sum)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	wSignature(&w, sc.alg, sc.hash, sig)
	return nil, w.Bytes(), nil
}
