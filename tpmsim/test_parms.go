package tpmsim

import (
	"slices"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdTestParms implements TPM2_TestParms (Part 3 §30.3).
// Validate supported public parameters without allocating an object.
func cmdTestParms(_ *TPM, c *cmdCtx) ([]byte, []byte, error) {
	r := c.p
	err := checkParameters(r)
	if r.Err() != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	return nil, nil, nil
}

func checkParameters(r *wire.Reader) error {
	typ := tpm2.TPMAlgID(r.U16())
	switch typ {
	case tpm2.TPMAlgKeyedHash:
		if tpm2.TPMAlgID(r.U16()) != tpm2.TPMAlgNull {
			return wire.ParamError(tpm2.TPMRCScheme, 1)
		}
		return nil
	case tpm2.TPMAlgRSA, tpm2.TPMAlgECC:
	default:
		return wire.ParamError(tpm2.TPMRCType, 1)
	}
	// RSA and ECC share a TPMT_SYM_DEF_OBJECT and a scheme selector.
	switch tpm2.TPMAlgID(r.U16()) {
	case tpm2.TPMAlgNull:
	case tpm2.TPMAlgAES:
		if r.U16() != 128 {
			return wire.ParamError(tpm2.TPMRCKeySize, 1)
		}
		if tpm2.TPMAlgID(r.U16()) != tpm2.TPMAlgCFB {
			return wire.ParamError(tpm2.TPMRCMode, 1)
		}
	default:
		return wire.ParamError(tpm2.TPMRCSymmetric, 1)
	}
	scheme := tpm2.TPMAlgID(r.U16())
	if scheme != tpm2.TPMAlgNull {
		if !supportedScheme(typ, scheme) {
			return wire.ParamError(tpm2.TPMRCScheme, 1)
		}
		if _, ok := tpmalg.LookupHash(tpm2.TPMAlgID(r.U16())); !ok {
			return wire.ParamError(tpm2.TPMRCHash, 1)
		}
	}
	if typ == tpm2.TPMAlgRSA {
		switch r.U16() {
		case 2048, 3072, 4096:
		default:
			return wire.ParamError(tpm2.TPMRCKeySize, 1)
		}
		if e := r.U32(); e != 0 && e != 65537 {
			return wire.ParamError(tpm2.TPMRCValue, 1)
		}
		return nil
	}
	if !slices.Contains(platformCurves[:], tpm2.TPMECCCurve(r.U16())) {
		return wire.ParamError(tpm2.TPMRCCurve, 1)
	}
	if tpm2.TPMAlgID(r.U16()) != tpm2.TPMAlgNull {
		return wire.ParamError(tpm2.TPMRCKDF, 1)
	}
	return nil
}

func supportedScheme(typ, scheme tpm2.TPMAlgID) bool {
	if typ == tpm2.TPMAlgRSA {
		return scheme == tpm2.TPMAlgRSASSA || scheme == tpm2.TPMAlgRSAPSS || scheme == tpm2.TPMAlgOAEP
	}
	return scheme == tpm2.TPMAlgECDSA || scheme == tpm2.TPMAlgECDH
}
