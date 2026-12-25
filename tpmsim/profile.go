package tpmsim

import (
	"crypto/fips140"
	"fmt"
	"slices"
)

// deviceProfile is resolved once at Open. Compatibility rules are independent
// of the reported vendor revision and of which EK certificates are issued.
type deviceProfile struct {
	Profile
	frames              frameLimits
	nvIndexMax          int
	defaultRevision     uint32
	seedSize            int
	seedDomain          string
	creationUsesNameAlg bool
	minImageVersion     int
}

type keyFamilies struct {
	mlkem bool
	mldsa bool
}

// TPM_PT_INPUT_BUFFER bounds each TPM2B_MAX_BUFFER, independently of frame size.
const maxInputBuffer = 1024

type frameLimits struct {
	command, response int
}

// A saved context must fit both the save response and a subsequent Load request.
func (f frameLimits) context() int { return min(f.command, f.response) - 10 }

func (p Profile) resolve() (deviceProfile, error) {
	d := deviceProfile{
		Profile:         p,
		frames:          frameLimits{command: 4096, response: 4096},
		nvIndexMax:      maxNVIndexSize,
		defaultRevision: defaultSpecRevision,
		seedSize:        32,
		minImageVersion: stateVersion,
	}
	if p.policyExtensions || p.digestCommands || p.families.mlkem || p.families.mldsa {
		d.platform = true
		d.defaultRevision = 185
	}
	if p.families.mlkem || p.families.mldsa {
		d.nvIndexMax = 8500
		d.seedSize = 64
		d.creationUsesNameAlg = true
	}
	if p.families.mldsa {
		if fips140.Version() == "v1.0.0" {
			return deviceProfile{}, fmt.Errorf("tpmsim: ML-DSA unavailable in Go cryptographic module v1.0.0")
		}
		d.seedDomain = "tpmsim/mldsa/v1/"
		d.minImageVersion = familyImageVersion
	}
	if p.families.mlkem {
		// Adding signing support preserves the seeded H-27 identity.
		d.seedDomain = "tpmsim/mlkem/v1/"
		d.minImageVersion = max(d.minImageVersion, mlkemImageVersion)
	}
	if d.platform && d.pcrAuthMask == 0 {
		d.pcrAuthMask = 1<<20 | 1<<21 | 1<<22
	}
	if d.pcrAuthMask>>pcrCount != 0 {
		return deviceProfile{}, fmt.Errorf("tpmsim: select at least one PCR in 0–23 for the authorization group")
	}
	if !p.nvBufferMaxExplicit {
		d.nvBufferMax = maxNVBuffer
	} else if p.nvBufferMax <= 0 {
		return deviceProfile{}, fmt.Errorf("tpmsim: profile NVBufferMax must be positive, got %d", p.nvBufferMax)
	} else if limit := min(maxNVBuffer, d.nvIndexMax); p.nvBufferMax > limit {
		return deviceProfile{}, fmt.Errorf("tpmsim: profile NVBufferMax %d exceeds maximum %d", p.nvBufferMax, limit)
	}
	return d, nil
}

func (p deviceProfile) manufactureEKs(requested []EKAlg) ([]EKAlg, error) {
	if len(requested) == 0 {
		algs := []EKAlg{EKRSA2048, EKECCP256}
		if p.families.mlkem {
			algs = append(algs, EKMLKEM768)
		}
		return algs, nil
	}
	if !p.families.mlkem && slices.Contains(requested, EKMLKEM768) {
		return nil, fmt.Errorf("tpmsim: H-27 requires WithMLKEM")
	}
	return slices.Clone(requested), nil
}

// TPMA_ML_PARAMETER_SET (Part 2, Table 47). External Mu stays disabled.
const (
	mlkem768Bit = 1 << 1
	mldsa65Bit  = 1 << 4
)

func (f keyFamilies) parameterSets() uint32 {
	var sets uint32
	if f.mlkem {
		sets |= mlkem768Bit
	}
	if f.mldsa {
		sets |= mldsa65Bit
	}
	return sets
}
