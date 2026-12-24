package tpmsim

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"io"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

// signScheme is a resolved TPMT_SIG_SCHEME: the signature algorithm and the
// hash algorithm it uses.
type signScheme struct {
	alg  tpm2.TPMAlgID
	hash tpm2.TPMAlgID // TPM_ALG_NULL for pure message signatures
}

func isSignScheme(keyType, alg tpm2.TPMAlgID) bool {
	switch keyType {
	case tpm2.TPMAlgRSA:
		return alg == tpm2.TPMAlgRSASSA || alg == tpm2.TPMAlgRSAPSS
	case tpm2.TPMAlgECC:
		switch alg {
		case tpm2.TPMAlgECDSA, tpm2.TPMAlgECDAA, tpm2.TPMAlgSM2, tpm2.TPMAlgECSchnorr:
			return true
		}
	}
	return false
}

func schemeHash(s tpm2.TPMTSigScheme) tpm2.TPMAlgID {
	switch s.Scheme {
	case tpm2.TPMAlgRSASSA:
		if d, err := s.Details.RSASSA(); err == nil {
			return d.HashAlg
		}
	case tpm2.TPMAlgRSAPSS:
		if d, err := s.Details.RSAPSS(); err == nil {
			return d.HashAlg
		}
	case tpm2.TPMAlgECDSA:
		if d, err := s.Details.ECDSA(); err == nil {
			return d.HashAlg
		}
	}
	return tpm2.TPMAlgNull
}

func keyScheme(pub *tpm2.TPMTPublic) (alg, hash tpm2.TPMAlgID) {
	var scheme tpm2.TPMIAlgSigScheme
	var details *tpm2.TPMUAsymScheme
	switch pub.Type {
	case tpm2.TPMAlgRSA:
		p, err := pub.Parameters.RSADetail()
		if err != nil {
			return tpm2.TPMAlgNull, tpm2.TPMAlgNull
		}
		scheme, details = p.Scheme.Scheme, &p.Scheme.Details
	case tpm2.TPMAlgECC:
		p, err := pub.Parameters.ECCDetail()
		if err != nil {
			return tpm2.TPMAlgNull, tpm2.TPMAlgNull
		}
		scheme, details = p.Scheme.Scheme, &p.Scheme.Details
	default:
		return tpm2.TPMAlgNull, tpm2.TPMAlgNull
	}
	return scheme, asymSchemeHash(scheme, details)
}

func asymSchemeHash(alg tpm2.TPMIAlgSigScheme, d *tpm2.TPMUAsymScheme) tpm2.TPMAlgID {
	switch alg {
	case tpm2.TPMAlgRSASSA:
		if v, err := d.RSASSA(); err == nil {
			return v.HashAlg
		}
	case tpm2.TPMAlgRSAPSS:
		if v, err := d.RSAPSS(); err == nil {
			return v.HashAlg
		}
	case tpm2.TPMAlgECDSA:
		if v, err := d.ECDSA(); err == nil {
			return v.HashAlg
		}
	}
	return tpm2.TPMAlgNull
}

// selectSignScheme requires an explicit scheme if the key has no default.
// Otherwise a non-NULL input must match both the default scheme and hash.
func selectSignScheme(pub *tpm2.TPMTPublic, in tpm2.TPMTSigScheme) (signScheme, bool) {
	if pub.Type == mldsa65.Algorithm || in.Scheme == mldsa65.Algorithm {
		return signScheme{}, false
	}
	objAlg, objHash := keyScheme(pub)
	inHash := schemeHash(in)
	switch {
	case objAlg == tpm2.TPMAlgNull:
		// Input and default cannot both be NULL.
		if in.Scheme == tpm2.TPMAlgNull {
			return signScheme{}, false
		}
		return signScheme{alg: in.Scheme, hash: inHash}, true
	case in.Scheme == tpm2.TPMAlgNull:
		return signScheme{alg: objAlg, hash: objHash}, true
	default:
		if objAlg != in.Scheme || objHash != inHash {
			return signScheme{}, false
		}
		return signScheme{alg: in.Scheme, hash: inHash}, true
	}
}

// signMessage receives the statement without its TPM2B size prefix.
// TPM2_Sign receives a digest directly and must skip this step.
func signMessage(rng io.Reader, priv crypto.Signer, sc signScheme, message []byte) ([]byte, error) {
	switch sc.alg {
	case tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA:
		digest, err := attestDigest(sc.hash, message)
		if err != nil {
			return nil, err
		}
		return signDigest(rng, priv, sc, digest)
	case mldsa65.Algorithm:
		key, ok := priv.(*mldsa.PrivateKey)
		if !ok || key == nil || key.PublicKey().Parameters() != mldsa.MLDSA65() {
			return nil, wire.Errorf(tpm2.TPMRCKey, "tpmsim: expected ML-DSA-65 key")
		}
		sig, err := key.Sign(nil, message, nil)
		if err != nil {
			return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: ML-DSA signing failed")
		}
		return sig, nil
	default:
		return nil, wire.Errorf(tpm2.TPMRCScheme, "tpmsim: unsupported message signature scheme")
	}
}

func signDigest(rng io.Reader, priv crypto.Signer, sc signScheme, digest []byte) ([]byte, error) {
	h, ok := tpmalg.LookupHash(sc.hash)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported hash algorithm %d", sc.hash)
	}
	if len(digest) != h.Size() {
		return nil, wire.Errorf(tpm2.TPMRCSize, "tpmsim: digest is %d bytes, the scheme hash needs %d", len(digest), h.Size())
	}
	switch key := priv.(type) {
	case *rsa.PrivateKey:
		switch sc.alg {
		case tpm2.TPMAlgRSASSA:
			sig, err := rsa.SignPKCS1v15(nil, key, h.Crypto, digest)
			if err != nil {
				return nil, wire.Errorf(tpm2.TPMRCScheme, "tpmsim: RSASSA signing failed: %v", err)
			}
			return sig, nil
		case tpm2.TPMAlgRSAPSS:
			sig, err := rsa.SignPSS(rng, key, h.Crypto, digest, &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h.Crypto,
			})
			if err != nil {
				return nil, wire.Errorf(tpm2.TPMRCScheme, "tpmsim: RSASSA-PSS signing failed: %v", err)
			}
			return sig, nil
		}
		return nil, wire.Errorf(tpm2.TPMRCScheme, "tpmsim: RSA key cannot use scheme %d", sc.alg)
	case *ecdsa.PrivateKey:
		if sc.alg != tpm2.TPMAlgECDSA {
			return nil, wire.Errorf(tpm2.TPMRCScheme, "tpmsim: ECC key cannot use scheme %d", sc.alg)
		}
		r, s, err := ecdsa.Sign(rng, key, digest)
		if err != nil {
			return nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: ECDSA signing failed: %v", err)
		}
		size := (key.Curve.Params().BitSize + 7) / 8
		return append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...), nil
	}
	return nil, wire.Errorf(tpm2.TPMRCScheme, "tpmsim: object has no signing key")
}

// hashCheckTicket covers the digest including its TPM2B length prefix.
func (s *TPM) hashCheckTicket(hier tpm2.TPMHandle, hashAlg tpm2.TPMAlgID, digest []byte) []byte {
	mac := hmac.New(sha512.New, s.hierarchyProof(hier))
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(tpm2.TPMSTHashCheck))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(hashAlg))
	mac.Write(hdr[:])
	var size [2]byte
	binary.BigEndian.PutUint16(size[:], uint16(len(digest)))
	mac.Write(size[:])
	mac.Write(digest)
	return mac.Sum(nil)
}

// creationTicket covers the raw Name and creation hash without TPM2B lengths.
func (s *TPM) creationTicket(hier tpm2.TPMHandle, name, creationHash []byte) []byte {
	mac := hmac.New(sha512.New, s.hierarchyProof(hier))
	mac.Write([]byte{0x80, 0x21})
	mac.Write(name)
	mac.Write(creationHash)
	return mac.Sum(nil)
}

// attestDigest hashes the marshaled TPMS_ATTEST once. The qualifying data is
// already in extraData.
func attestDigest(hashAlg tpm2.TPMAlgID, attest []byte) ([]byte, error) {
	h, ok := tpmalg.LookupHash(hashAlg)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported hash algorithm %d", hashAlg)
	}
	return h.Digest(attest), nil
}

func isGeneratedPrefix(data []byte) bool {
	return len(data) >= 4 && data[0] == 0xff && data[1] == 0x54 && data[2] == 0x43 && data[3] == 0x47
}
