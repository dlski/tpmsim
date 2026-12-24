package tpmsim

import (
	digestcmd "github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// checkResource separates installed handles from usable ones. Sequence
// handles share transient slots with keys, but have no TPMT_PUBLIC.
// LoadExternal with public data never confers a private-key operation.
func (s *TPM) checkResource(c *cmdCtx, i int, h tpm2.TPMHandle) error {
	if o := s.lookupObject(h); o != nil {
		if o.sequence != nil {
			switch c.cc {
			case tpm2.TPMCCContextSave, tpm2.TPMCCSequenceUpdate, tpm2.TPMCCSequenceComplete:
				return nil
			case tpm2.TPMCCEventSequenceComplete:
				if i == 1 {
					return nil
				}
			}
			return wire.HandleError(tpm2.TPMRCMode, i+1)
		}
		if !s.startup.hier.enabled(o.Hierarchy) {
			return wire.HandleError(tpm2.TPMRCHierarchy, i+1)
		}
		if o.external {
			switch c.cc {
			case tpm2.TPMCCContextSave, tpm2.TPMCCVerifySignature, tpm2.TPMCCReadPublic,
				tpm2.TPMCCMakeCredential, tpm2.TPMCCRSAEncrypt, tpm2.TPMCCECDHKeyGen,
				mlkem768.CCEncapsulate, digestcmd.CCVerifyDigestSignature:
				return nil
			case tpm2.TPMCCDuplicate:
				if i == 1 {
					return nil
				}
			case tpm2.TPMCCSign, digestcmd.CCSignDigest:
				return wire.Errorf(tpm2.TPMRCAuthUnavailable, "tpmsim: public-only key")
			case tpm2.TPMCCPolicySigned:
				if i == 0 {
					return nil
				}
			}
			return wire.HandleError(tpm2.TPMRCAttributes, i+1)
		}
	}
	if h == tpm2.TPMRHOwner || h == tpm2.TPMRHEndorsement || h == tpm2.TPMRHPlatform || h == tpm2.TPMRHPlatformNV {
		if !s.startup.hier.enabled(h) && c.cc != tpm2.TPMCCHierarchyControl {
			return wire.HandleError(tpm2.TPMRCHierarchy, i+1)
		}
	}
	if n := s.device.nv.lookup(h); n != nil {
		if !s.nvEnabled(n) {
			return wire.HandleError(tpm2.TPMRCHandle, i+1)
		}
	}
	return nil
}

func (s *TPM) nvEnabled(n *nvArea) bool {
	if n.platformCreated() {
		return s.startup.hier.enabled(tpm2.TPMRHPlatformNV)
	}
	return s.startup.hier.enabled(tpm2.TPMRHOwner)
}

// checkProvisioningHandle accepts the two provisioning handles named
// by TPMI_RH_PROVISION; a handle type mismatch is TPM_RC_VALUE on handle 1.
func checkProvisioningHandle(h tpm2.TPMHandle) error {
	if h != tpm2.TPMRHOwner && h != tpm2.TPMRHPlatform {
		return wire.HandleError(tpm2.TPMRCValue, 1)
	}
	return nil
}
