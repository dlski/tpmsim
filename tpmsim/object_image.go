package tpmsim

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"errors"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// objectImage is the durable form of a loaded object. It deliberately omits
// observation lifetimes and parent lifetimes.
type objectImage struct {
	ClearOnStart  bool
	Handle        tpm2.TPMHandle
	Hierarchy     tpm2.TPMHandle
	Parent        tpm2.TPMHandle
	Public        []byte // canonical TPMT_PUBLIC
	QualifiedName []byte
	Auth          []byte
	Key           []byte // PKCS#8 for RSA/ECC, private seed for ML-KEM or ML-DSA
	Sealed        []byte // sealed plaintext for keyed-hash objects
}

func encodeObject(o *object) (objectImage, error) {
	if o == nil || o.Public == nil {
		return objectImage{}, errors.New("tpmsim: nil object")
	}
	area := o.Area
	if o.Public.Type != mlkem768.Algorithm && o.Public.Type != mldsa65.Algorithm {
		area = tpm2.Marshal(*o.Public)
	}
	if len(o.Area) != 0 && !bytes.Equal(o.Area, area) {
		return objectImage{}, errors.New("tpmsim: object public area mismatch")
	}
	img := objectImage{
		ClearOnStart: o.clearOnStart, Handle: o.Handle, Hierarchy: o.Hierarchy, Parent: o.Parent,
		Public:        append([]byte(nil), area...),
		QualifiedName: append([]byte(nil), o.QualifiedName...),
		Auth:          append([]byte(nil), o.Auth...),
	}
	switch o.Public.Type {
	case tpm2.TPMAlgRSA, tpm2.TPMAlgECC:
		if o.Priv == nil || len(o.sealed) != 0 {
			return objectImage{}, errors.New("tpmsim: inconsistent object key")
		}
		der, err := x509.MarshalPKCS8PrivateKey(o.Priv)
		if err != nil {
			return objectImage{}, err
		}
		img.Key = der
	case tpm2.TPMAlgKeyedHash:
		if o.Priv != nil || len(o.sealed) == 0 {
			return objectImage{}, errors.New("tpmsim: inconsistent sealed object")
		}
		img.Sealed = append([]byte(nil), o.sealed...)

	case mldsa65.Algorithm:
		if o.kem != nil || len(o.sealed) != 0 || !o.validDSAIdentity() {
			return objectImage{}, errors.New("tpmsim: invalid ML-DSA object")
		}
		img.Key = o.mlSeed()
	case mlkem768.Algorithm:
		if o.kem == nil || o.Priv != nil || len(o.sealed) != 0 || !o.validKEMIdentity() {
			return objectImage{}, errors.New("tpmsim: invalid ML-KEM object")
		}
		img.Key = o.kem.Bytes()
	default:
		return objectImage{}, errors.New("tpmsim: unsupported object type")
	}
	return img, nil
}

func decodeObject(img objectImage) (*object, error) {
	if !imageHierarchyOK(img.Hierarchy) {
		return nil, errors.New("tpmsim: invalid object hierarchy")
	}
	decoded, err := decodePublic(img.Public)
	if err != nil {
		return nil, errors.New("tpmsim: malformed object public")
	}
	area := decoded.bytes()
	if !bytes.Equal(area, img.Public) {
		return nil, errors.New("tpmsim: noncanonical object public")
	}
	if decoded.isKEM() || decoded.isDSA() {
		return restoreMLImage(img, decoded)
	}
	pub := decoded.header
	if tpmalg.DigestSize(pub.NameAlg) == 0 {
		return nil, errors.New("tpmsim: unsupported object name algorithm")
	}
	signer, sealed, err := imageMaterial(pub, img.Key, img.Sealed)
	if err != nil {
		return nil, err
	}
	if pub.Type == tpm2.TPMAlgKeyedHash && len(img.Auth) > tpmalg.DigestSize(pub.NameAlg) {
		return nil, errors.New("tpmsim: sealed auth too long")
	}
	if len(img.QualifiedName) != 2+tpmalg.DigestSize(pub.NameAlg) ||
		binary.BigEndian.Uint16(img.QualifiedName[:2]) != uint16(pub.NameAlg) {
		return nil, errors.New("tpmsim: invalid QualifiedName")
	}
	name, err := objectName(pub)
	if err != nil {
		return nil, err
	}
	return &object{
		clearOnStart: img.ClearOnStart || pub.ObjectAttributes.STClear, Handle: img.Handle, Public: pub, Area: append([]byte(nil), area...),
		Name: name, QualifiedName: append([]byte(nil), img.QualifiedName...),
		Auth: append([]byte(nil), img.Auth...), Priv: signer, sealed: sealed,
		Parent: img.Parent, Hierarchy: img.Hierarchy,
	}, nil
}

func imageMaterial(pub *tpm2.TPMTPublic, key, sealed []byte) (crypto.Signer, []byte, error) {
	switch pub.Type {
	case tpm2.TPMAlgRSA, tpm2.TPMAlgECC:
		if len(key) == 0 || len(sealed) != 0 {
			return nil, nil, errors.New("tpmsim: inconsistent asymmetric object")
		}
		if _, err := keyKind(pub); err != nil {
			return nil, nil, err
		}
		if err := schemeChecks(pub, 1); err != nil {
			return nil, nil, err
		}
		k, err := x509.ParsePKCS8PrivateKey(key)
		if err != nil {
			return nil, nil, errors.New("tpmsim: malformed object key")
		}
		signer, ok := k.(crypto.Signer)
		if !ok {
			return nil, nil, errors.New("tpmsim: object key is not a signer")
		}
		want, err := tpm2.Pub(*pub)
		if err != nil {
			return nil, nil, errors.New("tpmsim: invalid object public key")
		}
		if !imageKeyEqual(want, signer.Public()) {
			return nil, nil, errors.New("tpmsim: key does not match public")
		}
		return signer, nil, nil
	case tpm2.TPMAlgKeyedHash:
		if len(key) != 0 {
			return nil, nil, errors.New("tpmsim: sealed object carries a key")
		}
		if err := checkKeyedTemplate(pub); err != nil {
			return nil, nil, err
		}
		if len(sealed) == 0 || len(sealed) > 128 {
			return nil, nil, errors.New("tpmsim: invalid sealed plaintext size")
		}
		u, err := pub.Unique.KeyedHash()
		if err != nil || len(u.Buffer) != tpmalg.DigestSize(pub.NameAlg) {
			return nil, nil, errors.New("tpmsim: invalid sealed public unique")
		}
		return nil, append([]byte(nil), sealed...), nil
	default:
		return nil, nil, errors.New("tpmsim: unsupported object type")
	}
}

func imageKeyEqual(a, b crypto.PublicKey) bool {
	switch a := a.(type) {
	case *rsa.PublicKey:
		b, ok := b.(*rsa.PublicKey)
		return ok && a.Equal(b)
	case *ecdsa.PublicKey:
		b, ok := b.(*ecdsa.PublicKey)
		return ok && a.Equal(b)
	}
	return false
}

func imageHierarchyOK(h tpm2.TPMHandle) bool {
	switch h {
	case tpm2.TPMRHEndorsement, tpm2.TPMRHOwner, tpm2.TPMRHPlatform, tpm2.TPMRHNull:
		return true
	}
	return false
}
