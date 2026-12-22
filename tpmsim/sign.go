package tpmsim

import (
	"example.org/tpmsim/internal/wire"

	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/binary"
	"io"

	tpmalg "example.org/tpmsim/internal/alg"
	"github.com/google/go-tpm/tpm2"
)

// signScheme is a resolved TPMT_SIG_SCHEME: the signature algorithm and the
// hash algorithm it uses.
type signScheme struct {
	alg  tpm2.TPMAlgID // RSASSA, RSAPSS or ECDSA
	hash tpm2.TPMAlgID // never TPM_ALG_NULL once resolved
}

// isSignScheme reports whether alg is a signature scheme for keyType, the test
// the reference's CryptIsAsymSignScheme performs.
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

// schemeHash extracts the hash algorithm from a TPMT_SIG_SCHEME.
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

// keyScheme returns the default signature scheme recorded in a key template.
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

// asymSchemeHash extracts the hash algorithm from a key template's scheme.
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

// selectSignScheme resolves the signature scheme for a signing key, following
// the reference's CryptSelectSignScheme: a key with no default scheme needs an
// explicit one, a key with a default scheme accepts TPM_ALG_NULL and otherwise
// requires the same scheme and hash.
func selectSignScheme(pub *tpm2.TPMTPublic, in tpm2.TPMTSigScheme) (signScheme, bool) {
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

// signDigest signs an already computed digest with a resolved scheme.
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

// hashCheckTicket computes a TPMT_TK_HASHCHECK digest, exactly as the
// reference's TicketComputeHashCheck does:
//
//	HMAC_SHA512(proof, TPM_ST_HASHCHECK ‖ hashAlg ‖ TPM2B(digest))
//
// The ticket is computed over the *digest*, never over the hashed message, so
// TPM2_Hash and TPM2_Sign share one contract.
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

// creationTicket computes a TPMT_TK_CREATION digest, following the
// reference's TicketComputeCreation:
//
//	HMAC_SHA512(proof, TPM_ST_CREATION ‖ name ‖ creationHash)
func (s *TPM) creationTicket(hier tpm2.TPMHandle, name, creationHash []byte) []byte {
	mac := hmac.New(sha512.New, s.hierarchyProof(hier))
	mac.Write([]byte{0x80, 0x21})
	mac.Write(name)
	mac.Write(creationHash)
	return mac.Sum(nil)
}

// attestDigest computes the digest an attestation command signs: one hash of
// the marshalled TPMS_ATTEST. The qualifying data is carried in the
// attestation's extraData and is not folded into the digest, which is what the
// reference implementation does (verified against it, see CONFORMANCE.md).
func attestDigest(hashAlg tpm2.TPMAlgID, attest []byte) ([]byte, error) {
	h, ok := tpmalg.LookupHash(hashAlg)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: unsupported hash algorithm %d", hashAlg)
	}
	return h.Digest(attest), nil
}

// isGeneratedPrefix reports whether data begins with TPM_GENERATED_VALUE, the
// test the reference's TicketIsSafe performs.
func isGeneratedPrefix(data []byte) bool {
	return len(data) >= 4 && data[0] == 0xff && data[1] == 0x54 && data[2] == 0x43 && data[3] == 0x47
}
