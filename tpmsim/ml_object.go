package tpmsim

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"strconv"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

func (s *TPM) createMLChild(seq uint64, parent *object, area publicArea, data []byte) (*object, error) {
	label := "child/" + strconv.FormatUint(seq, 10) + "/" + string(parent.QualifiedName)
	if area.isDSA() {
		return generateDSA(area.dsa, parent, s.cfg.seed, label, data)
	}
	return generateKEM(area.kem, parent, s.cfg.seed, label, data)
}

func (o *object) mlSeed() []byte {
	if o.kem != nil {
		return o.kem.Bytes()
	}
	if k, ok := o.Priv.(*mldsa.PrivateKey); ok && k != nil {
		return k.Bytes()
	}
	return nil
}

func (area publicArea) restoreML(seed []byte) (*object, error) {
	if area.isDSA() {
		return restoreDSA(area.dsa, seed)
	}
	return restoreKEM(area.kem, seed)
}

func mlName(id tpm2.TPMAlgID, area []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(id)), tpmalg.Digest(id, area)...)
}

func (s *TPM) loadMLChild(parent *object, area publicArea, blob []byte) (*object, error) {
	body, ok := bytes.CutPrefix(blob, []byte(privateEnvelopeMagic))
	if !ok {
		return nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	seed, auth, data, err := s.unwrapKey(parent, area.bytes(), body)
	if err != nil || len(data) != 0 {
		return nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	obj, err := area.restoreML(seed)
	if err != nil {
		return nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	obj.Auth = auth
	return obj, nil
}

func restoreMLImage(img objectImage, area publicArea) (*object, error) {
	size := tpmalg.DigestSize(area.header.NameAlg)
	if len(img.Sealed) != 0 || len(img.Auth) > size || len(img.QualifiedName) != 2+size ||
		binary.BigEndian.Uint16(img.QualifiedName) != uint16(area.header.NameAlg) {
		return nil, errors.New("tpmsim: invalid ML object image")
	}
	o, err := area.restoreML(img.Key)
	if err != nil {
		return nil, err
	}
	o.Auth = bytes.Clone(img.Auth)
	o.QualifiedName = bytes.Clone(img.QualifiedName)
	o.Handle, o.Parent, o.Hierarchy = img.Handle, img.Parent, img.Hierarchy
	o.clearOnStart = img.ClearOnStart || area.header.ObjectAttributes.STClear
	return o, nil
}

func checkMLParent(a tpm2.TPMAObject, parent *object) error {
	if parent == nil || parent.Public.ObjectAttributes.FixedTPM {
		if a.FixedTPM != a.FixedParent {
			return wire.ParamError(tpm2.TPMRCAttributes, 2)
		}
	} else if a.FixedTPM || a.EncryptedDuplication != parent.Public.ObjectAttributes.EncryptedDuplication {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	return nil
}
