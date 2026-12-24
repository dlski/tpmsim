package tpmsim

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"errors"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

func parseKEM(area []byte) (*mlkem768.Public, error) {
	p, err := mlkem768.Parse(tpm2.BytesAs2B[tpm2.TPMTPublic](area))
	if err != nil {
		return nil, publicParameterError(err)
	}
	return &p, nil
}

func checkPrivateKEM(p *mlkem768.Public) error {
	a := p.ObjectAttributes
	if a.SignEncrypt || a.X509Sign || !a.Decrypt || !a.SensitiveDataOrigin {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	// The current device has no firmware- or SVN-limited hierarchy.
	// go-tpm v0.9.8 carries svnLimited in bit 9 of TPMA_OBJECT.
	if a.FirmwareLimited || a.GetReservedBit(9) || (a.FixedTPM && (!a.FixedParent || a.EncryptedDuplication)) {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	if a.Restricted != (p.SymmetricBits != 0) {
		return wire.ParamError(tpm2.TPMRCSymmetric, 2)
	}
	return nil
}

func newKEMObject(p *mlkem768.Public, key *mlkem.DecapsulationKey768) *object {
	pub := kemPublicArea(p)
	area := pub.bytes()
	return &object{Public: pub.header, Area: area, Name: mlName(p.NameAlg, area), kem: key}
}

// Derive primaries from the original template, including any caller-provided
// unique value. The published area receives the generated public key.
func generateKEM(p *mlkem768.Public, parent *object, seed []byte, label string, data []byte) (*object, error) {
	if err := checkPrivateKEM(p); err != nil {
		return nil, err
	}
	if err := checkMLParent(p.ObjectAttributes, parent); err != nil {
		return nil, err
	}
	if len(data) != 0 {
		return nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	var key *mlkem.DecapsulationKey768
	var err error
	if seed == nil {
		key, err = mlkem.GenerateKey768()
	} else {
		tmpl := p.TPM2B()
		material, e := hkdf.Key(sha512.New, seed, tmpl.Bytes(), "tpmsim/mlkem768/v1/"+label, mlkem.SeedSize)
		if e != nil {
			return nil, e
		}
		key, err = mlkem.NewDecapsulationKey768(material)
	}
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: ML-KEM generation failed")
	}
	p.Unique = key.EncapsulationKey().Bytes()
	return newKEMObject(p, key), nil
}

func restoreKEM(p *mlkem768.Public, seed []byte) (*object, error) {
	if err := checkPrivateKEM(p); err != nil {
		return nil, err
	}
	k, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil || !bytes.Equal(k.EncapsulationKey().Bytes(), p.Unique) {
		return nil, errors.New("tpmsim: inconsistent ML-KEM object")
	}
	return newKEMObject(p, k), nil
}

func externalKEM(p *mlkem768.Public, hierarchy tpm2.TPMHandle) (*object, error) {
	// Part 2 §8.3.3.1. A public-only key carries no trusted usage attributes.
	if _, err := mlkem.NewEncapsulationKey768(p.Unique); err != nil {
		return nil, wire.ParamError(tpm2.TPMRCKey, 2)
	}
	o := newKEMObject(p, nil)
	o.external = true
	o.Hierarchy = hierarchy
	o.QualifiedName = bytes.Clone(o.Name)
	o.clearOnStart = p.ObjectAttributes.STClear
	return o, nil
}

func (o *object) kemPublic() (*mlkem768.Public, error) {
	if o.Public == nil || o.Public.Type != mlkem768.Algorithm {
		return nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	return parseKEM(o.Area)
}

// cmdEncapsulate implements TPM2_Encapsulate (Part 3 §14.10).
// Public use does not authorize or trust the recipient's key attributes.
func cmdEncapsulate(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	p, err := obj.kemPublic()
	if err != nil {
		return nil, nil, err
	}
	key, err := mlkem.NewEncapsulationKey768(p.Unique)
	if err != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	secret, ct := key.Encapsulate()
	var w wire.Writer
	w.TPM2B(secret)
	w.TPM2B(ct)
	return nil, w.Bytes(), nil
}

// cmdDecapsulate implements TPM2_Decapsulate (Part 3 §14.11).
func cmdDecapsulate(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	ct := c.p.TPM2B()
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if obj.kem == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCKey, 1)
	}
	attrs := obj.Public.ObjectAttributes
	if attrs.Restricted || !attrs.Decrypt {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	secret, err := obj.kem.Decapsulate(ct)
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	var w wire.Writer
	w.TPM2B(secret)
	return nil, w.Bytes(), nil
}

func (o *object) validKEMIdentity() bool {
	p, err := o.kemPublic()
	return err == nil && p.NameAlg == o.Public.NameAlg && p.ObjectAttributes == o.Public.ObjectAttributes &&
		bytes.Equal(p.AuthPolicy, o.Public.AuthPolicy.Buffer) && bytes.Equal(o.Name, mlName(p.NameAlg, o.Area)) &&
		(o.kem == nil || bytes.Equal(p.Unique, o.kem.EncapsulationKey().Bytes()))
}
