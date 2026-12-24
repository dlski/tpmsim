package tpmsim

import (
	"crypto/hmac"

	digestcmd "github.com/dlski/tpmsim/tpmsim/digest"
	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

// Both v185 digest commands take their scheme exclusively from the key.
// RSA and ECDSA use an empty TPM2B_SIGNATURE_CTX (Part 2 §11.3.8).
func readDigestInput(r *wire.Reader, pub *tpm2.TPMTPublic) (signScheme, []byte, error) {
	if !isSigningObject(pub) {
		return signScheme{}, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	if pub.Type == mldsa65.Algorithm {
		return signScheme{}, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	alg, hash := keyScheme(pub)
	switch alg {
	case tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA:
	default:
		return signScheme{}, nil, wire.HandleError(tpm2.TPMRCScheme, 1)
	}
	h, ok := tpmalg.LookupHash(hash)
	if !ok {
		return signScheme{}, nil, wire.HandleError(tpm2.TPMRCScheme, 1)
	}
	if _, err := readExternalB2Max(r, 0, 1); err != nil {
		return signScheme{}, nil, err
	}
	sum, err := readExternalB2Max(r, h.Size(), 2)
	if err != nil {
		return signScheme{}, nil, err
	}
	if len(sum) != h.Size() {
		return signScheme{}, nil, wire.ParamError(tpm2.TPMRCSize, 2)
	}
	return signScheme{alg: alg, hash: hash}, sum, nil
}

// cmdVerifyDigestSignature implements TPM2_VerifyDigestSignature (Part 3 §20.4).
func cmdVerifyDigestSignature(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	sc, sum, err := readDigestInput(c.p, obj.Public)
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
		mac = s.verifiedTicket(digestcmd.STDigestVerified, hier, sum, obj.Name, sc.hash)
	}
	var w wire.Writer
	w.U16(uint16(digestcmd.STDigestVerified))
	w.U32(uint32(hier))
	w.U16(uint16(sc.hash))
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
	sc, sum, err := readDigestInput(c.p, obj.Public)
	if err != nil {
		return nil, nil, err
	}
	tag := tpm2.TPMST(c.p.U16())
	hier := c.p.Handle()
	mac, err := readExternalB2Max(c.p, maxDigestSize, 3)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if tag != tpm2.TPMSTHashCheck {
		return nil, nil, wire.ParamError(tpm2.TPMRCTag, 3)
	}
	if !isExternalHierarchy(hier) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	if obj.Public.ObjectAttributes.Restricted || len(mac) != 0 {
		if hier == tpm2.TPMRHNull || !hmac.Equal(mac, s.hashCheckTicket(hier, sc.hash, sum)) {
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
