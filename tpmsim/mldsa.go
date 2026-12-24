package tpmsim

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha512"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

func checkPrivateDSA(p *mldsa65.Public) error {
	a := p.ObjectAttributes
	if !a.Restricted || !a.SignEncrypt || a.Decrypt || a.X509Sign || !a.SensitiveDataOrigin {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	if a.FirmwareLimited || a.GetReservedBit(9) || a.FixedTPM && (!a.FixedParent || a.EncryptedDuplication) {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	return nil
}

func generateDSA(p *mldsa65.Public, parent *object, seed []byte, label string, data []byte) (*object, error) {
	if err := checkPrivateDSA(p); err != nil {
		return nil, err
	}
	if err := checkMLParent(p.ObjectAttributes, parent); err != nil {
		return nil, err
	}
	if len(data) != 0 {
		return nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	var key *mldsa.PrivateKey
	var err error
	if seed == nil {
		key, err = mldsa.GenerateKey(mldsa.MLDSA65())
	} else {
		template := p.TPM2B()
		material, e := hkdf.Key(sha512.New, seed, template.Bytes(), "tpmsim/mldsa65/v1/"+label, mldsa.PrivateKeySize)
		if e != nil {
			return nil, e
		}
		key, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), material)
	}
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: ML-DSA generation failed")
	}
	p.Unique = key.PublicKey().Bytes()
	return newDSAObject(dsaPublicArea(p), key), nil
}

func newDSAObject(area publicArea, key *mldsa.PrivateKey) *object {
	raw := area.bytes()
	o := &object{Public: area.header, Area: raw, Name: mlName(area.header.NameAlg, raw)}
	if key != nil {
		o.Priv = key
	}
	return o
}

func restoreDSA(p *mldsa65.Public, seed []byte) (*object, error) {
	if err := checkPrivateDSA(p); err != nil {
		return nil, err
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil || !bytes.Equal(key.PublicKey().Bytes(), p.Unique) {
		return nil, errors.New("tpmsim: inconsistent ML-DSA object")
	}
	return newDSAObject(dsaPublicArea(p), key), nil
}

func externalDSA(area publicArea, hierarchy tpm2.TPMHandle) (*object, error) {
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), area.dsa.Unique); err != nil {
		return nil, wire.ParamError(tpm2.TPMRCKey, 2)
	}
	o := newDSAObject(area, nil)
	o.external = true
	o.Hierarchy = hierarchy
	o.QualifiedName = bytes.Clone(o.Name)
	o.clearOnStart = o.Public.ObjectAttributes.STClear
	return o, nil
}

func (o *object) validDSAIdentity() bool {
	key, ok := o.Priv.(*mldsa.PrivateKey)
	if !ok || key == nil {
		return false
	}
	p, err := mldsa65.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](o.Area))
	return err == nil && checkPrivateDSA(&p) == nil && p.NameAlg == o.Public.NameAlg && p.ObjectAttributes == o.Public.ObjectAttributes &&
		bytes.Equal(p.AuthPolicy, o.Public.AuthPolicy.Buffer) && bytes.Equal(o.Name, mlName(p.NameAlg, o.Area)) && bytes.Equal(p.Unique, key.PublicKey().Bytes())
}
