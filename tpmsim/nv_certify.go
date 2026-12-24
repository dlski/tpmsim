package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdNVCertify implements TPM2_NV_Certify (Part 3 §31.16).
// Authorize the signer and index separately before signing the selected NV data.
func cmdNVCertify(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	signer, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if !isSigningObject(signer.Public) {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	n := c.nvView(s, c.handles[2])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 3)
	}
	qualifying := append([]byte(nil), c.p.TPM2B()...)
	inScheme, err := parseSigScheme(c.p, s.profile.families)
	if err != nil {
		return nil, nil, err
	}
	size := c.p.U16()
	offset := c.p.U16()
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	sc, err := attestScheme(signer.Public, inScheme)
	if err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 1, n, nvReadAccess); err != nil {
		return nil, nil, err
	}
	if !n.Written {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVUninitialized, "tpmsim: NV index 0x%x is not written", uint32(n.Index))
	}
	if int(offset)+int(size) > len(n.Data) {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVRange, "tpmsim: certification exceeds NV index 0x%x", uint32(n.Index))
	}
	if int(size) > s.profile.nvBufferMax {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}

	indexName := nvName(n)
	var w wire.Writer
	if size == 0 && offset == 0 {
		digest, err := attestDigest(sc.dataHash, n.Data)
		if err != nil {
			return nil, nil, err
		}
		s.wAttest(&w, tpm2.TPMSTAttestNVDigest, signer, qualifying)
		w.TPM2B(indexName)
		w.TPM2B(digest)
	} else {
		contents := n.Data[offset : int(offset)+int(size)]
		s.wAttest(&w, tpm2.TPMSTAttestNV, signer, qualifying)
		w.TPM2B(indexName)
		w.U16(offset)
		w.TPM2B(contents)
	}
	out, err := s.signAttestation(signer, sc, w.Bytes())
	if err != nil {
		return nil, nil, err
	}
	// Attribute an oversized data selection to size when the envelope fits.
	if capacity := s.responseCapacity(c); len(out) > capacity && len(out)-int(size) <= capacity {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 3)
	}
	return nil, out, nil
}
