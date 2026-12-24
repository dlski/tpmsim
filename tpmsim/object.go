package tpmsim

import (
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// A storage parent needs a loaded private decryption key (Part 3 §§12.1–12.2).
func (o *object) storageParent() bool {
	if o.Public == nil || o.external {
		return false
	}
	a := o.Public.ObjectAttributes
	if !a.Restricted || !a.Decrypt || a.SignEncrypt {
		return false
	}
	switch o.Public.Type {
	case tpm2.TPMAlgRSA, tpm2.TPMAlgECC:
		return o.Priv != nil

	case mlkem768.Algorithm:
		return o.kem != nil
	}
	return false
}

// asymScheme returns a key template's scheme, its hash and its symmetric
// algorithm.
func asymScheme(pub *tpm2.TPMTPublic) (scheme, hash, sym tpm2.TPMAlgID) {
	switch pub.Type {
	case tpm2.TPMAlgRSA:
		p, err := pub.Parameters.RSADetail()
		if err != nil {
			return tpm2.TPMAlgNull, tpm2.TPMAlgNull, tpm2.TPMAlgNull
		}
		return p.Scheme.Scheme, asymSchemeHash(p.Scheme.Scheme, &p.Scheme.Details), p.Symmetric.Algorithm
	case tpm2.TPMAlgECC:
		p, err := pub.Parameters.ECCDetail()
		if err != nil {
			return tpm2.TPMAlgNull, tpm2.TPMAlgNull, tpm2.TPMAlgNull
		}
		return p.Scheme.Scheme, asymSchemeHash(p.Scheme.Scheme, &p.Scheme.Details), p.Symmetric.Algorithm
	}
	return tpm2.TPMAlgNull, tpm2.TPMAlgNull, tpm2.TPMAlgNull
}

func isDecryptScheme(keyType, alg tpm2.TPMAlgID) bool {
	switch keyType {
	case tpm2.TPMAlgRSA:
		return alg == tpm2.TPMAlgRSAES || alg == tpm2.TPMAlgOAEP
	case tpm2.TPMAlgECC:
		return alg == tpm2.TPMAlgECDH
	}
	return false
}

// schemeChecks validates the scheme and symmetric parameters of a new public
// area. n is the 1-based parameter number of the public area in the command,
// used for the response code.
func schemeChecks(pub *tpm2.TPMTPublic, n int) error {
	if pub.Type != tpm2.TPMAlgRSA && pub.Type != tpm2.TPMAlgECC {
		return nil
	}
	a := pub.ObjectAttributes
	scheme, hash, sym := asymScheme(pub)

	switch {
	case a.SignEncrypt == a.Decrypt:
		// Both or neither set: the scheme has to be NULL.
		if scheme != tpm2.TPMAlgNull {
			return wire.ParamError(tpm2.TPMRCScheme, n)
		}
	case a.SignEncrypt:
		if isSignScheme(pub.Type, scheme) {
			if hash == tpm2.TPMAlgNull {
				return wire.ParamError(tpm2.TPMRCScheme, n)
			}
		} else if a.Restricted || scheme != tpm2.TPMAlgNull {
			// A restricted signing key must name a signing scheme.
			return wire.ParamError(tpm2.TPMRCScheme, n)
		}
	case a.Decrypt:
		if a.Restricted {
			if scheme != tpm2.TPMAlgNull {
				return wire.ParamError(tpm2.TPMRCScheme, n)
			}
		} else if scheme != tpm2.TPMAlgNull && !isDecryptScheme(pub.Type, scheme) {
			return wire.ParamError(tpm2.TPMRCScheme, n)
		}
	}

	// Only a restricted decryption key (an ordinary parent) may carry a
	// symmetric algorithm; everything else must be TPM_ALG_NULL.
	if !a.Restricted || !a.Decrypt {
		if sym != tpm2.TPMAlgNull {
			return wire.ParamError(tpm2.TPMRCSymmetric, n)
		}
	} else if sym == tpm2.TPMAlgNull {
		return wire.ParamError(tpm2.TPMRCSymmetric, n)
	}

	if pub.Type == tpm2.TPMAlgECC {
		p, err := pub.Parameters.ECCDetail()
		if err != nil {
			return wire.ParamError(tpm2.TPMRCScheme, n)
		}
		switch p.CurveID {
		case tpm2.TPMECCNistP192, tpm2.TPMECCNistP224, tpm2.TPMECCNistP256,
			tpm2.TPMECCNistP384, tpm2.TPMECCNistP521:
		default:
			return wire.ParamError(tpm2.TPMRCCurve, n)
		}
		if p.KDF.Scheme != tpm2.TPMAlgNull {
			return wire.ParamError(tpm2.TPMRCKDF, n)
		}
	}
	return nil
}
