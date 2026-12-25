package tpmsim

import (
	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// Part 1 §14.7. The group policy persists. Its password lives in pcrState
// and is cleared by Clear and Startup(CLEAR).
type pcrPolicy struct {
	Mask   uint32
	Hash   tpm2.TPMAlgID
	Digest []byte
}

func (p pcrPolicy) validFor(profile deviceProfile) bool {
	return p.Mask != 0 && p.Mask == profile.pcrAuthMask && len(p.Digest) != 0 &&
		len(p.Digest) == tpmalg.DigestSize(p.Hash)
}

func (p Profile) pcrAuthMember(index tpm2.TPMHandle) bool {
	return index < pcrCount && p.pcrAuthMask&(1<<index) != 0
}

// Both properties select the same group, across all allocated banks.
func (p Profile) pcrAuthProperties(property, count uint32) ([]byte, bool, error) {
	mask := make(pcrMask, wire.PCRSelectMin)
	for i := range pcrCount {
		if p.pcrAuthMember(tpm2.TPMHandle(i)) {
			mask.set(i)
		}
	}
	var tags []tpm2.TPMPTPCR
	for _, tag := range []tpm2.TPMPTPCR{tpm2.TPMPTPCRPolicy, tpm2.TPMPTPCRAuth} {
		if uint32(tag) >= property {
			tags = append(tags, tag)
		}
	}
	n := min(count, uint32(len(tags)))
	var out wire.Writer
	out.U32(n)
	for _, tag := range tags[:n] {
		out.U32(uint32(tag))
		out.U8(uint8(len(mask)))
		out.Raw(mask)
	}
	return out.Bytes(), int(n) < len(tags), nil
}

// cmdPCRSetAuthPolicy implements TPM2_PCR_SetAuthPolicy (Part 3 §22.6).
func cmdPCRSetAuthPolicy(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.handles[0] != tpm2.TPMRHPlatform {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	digest, err := c.p.BoundedTPM2B(maxDigestSize, 1)
	if err != nil {
		return nil, nil, err
	}
	alg := tpm2.TPMAlgID(c.p.U16())
	index := c.p.Handle()
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if alg != tpm2.TPMAlgNull && tpmalg.DigestSize(alg) == 0 {
		return nil, nil, wire.ParamError(tpm2.TPMRCHash, 2)
	}
	if len(digest) != tpmalg.DigestSize(alg) {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	if !s.profile.pcrAuthMember(index) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 3)
	}
	var next pcrPolicy
	if alg != tpm2.TPMAlgNull {
		next = pcrPolicy{Mask: s.profile.pcrAuthMask, Hash: alg, Digest: digest}
	}
	s.device.pcrPolicy = next
	return nil, nil, nil
}

// cmdPCRSetAuthValue implements TPM2_PCR_SetAuthValue (Part 3 §22.7).
func cmdPCRSetAuthValue(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	auth, err := wire.ReadAuthValue(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if !s.profile.pcrAuthMember(c.handles[0]) {
		return nil, nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: PCR is outside the authorization group")
	}
	s.startup.pcr.auth = auth
	c.sessions[0].responseAuthValue = auth
	return nil, nil, nil
}
