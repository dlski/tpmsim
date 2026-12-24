package tpmsim

import (
	"bytes"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

// checkAuthSize applies the Name algorithm limit to a canonical credential.
// Creation and rotation commands carry this value in parameter 1.
func checkAuthSize(auth []byte, nameAlg tpm2.TPMAlgID) error {
	if size := tpmalg.DigestSize(nameAlg); size == 0 || len(auth) > size {
		return wire.ParamError(tpm2.TPMRCSize, 1)
	}
	return nil
}

// changeAuthObjectHandle reports whether h can be a TPMI_DH_OBJECT handle.
// Permanent handles, including hierarchies, are not object handles here.
func changeAuthObjectHandle(h tpm2.TPMHandle) bool {
	return h>>24 == 0x80 || h>>24 == 0x81
}

// changeAuthPublicIdentity checks that the object's cached public area, Name
// and (in the platform profile) Qualified Name still describe the same entity.
func changeAuthPublicIdentity(o *object) bool {
	if o == nil || o.Public == nil || len(o.Name) == 0 {
		return false
	}
	if o.Public.Type == mldsa65.Algorithm {
		return o.validDSAIdentity()
	}
	if o.Public.Type == mlkem768.Algorithm {
		return o.validKEMIdentity()
	}
	name, err := objectName(o.Public)
	if err != nil || !bytes.Equal(name, o.Name) {
		return false
	}
	area := tpm2.Marshal(*o.Public)
	return len(o.Area) == 0 || bytes.Equal(o.Area, area)
}

// cmdObjectChangeAuth implements TPM2_ObjectChangeAuth (Part 3 §12.8).
// The new authorization takes effect on loading the returned private area. The
// loaded object retains its current authorization.
func cmdObjectChangeAuth(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if !changeAuthObjectHandle(c.handles[0]) {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	if !changeAuthObjectHandle(c.handles[1]) {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 2)
	}
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	parent, err := s.objectAt(c.handles[1], 2)
	if err != nil {
		return nil, nil, err
	}

	auth, err := wire.ReadAuthValue(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}

	if obj.sequence != nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	if !changeAuthPublicIdentity(obj) {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	if err := checkAuthSize(auth, obj.Public.NameAlg); err != nil {
		return nil, nil, err
	}

	// A primary object has no parent object, and an external object has no
	// device-protected parent chain. Neither can be reauthorized under a parent.
	if obj.external || obj.Parent == 0 {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 2)
	}
	if parent.sequence != nil || parent.external || !changeAuthPublicIdentity(parent) {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 2)
	}
	if len(obj.QualifiedName) == 0 || len(parent.QualifiedName) == 0 {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 2)
	}
	expected, err := qualifiedName(obj.Public.NameAlg, parent.QualifiedName, obj.Name)
	if err != nil || !bytes.Equal(expected, obj.QualifiedName) {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 2)
	}

	var blob []byte
	if seed := obj.mlSeed(); seed != nil {
		blob, err = s.wrapKey(parent, obj.Area, seed, auth, nil)
		if err != nil {
			return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: wrapping private seed")
		}
	} else if obj.Public.Type == tpm2.TPMAlgKeyedHash {
		if obj.Priv != nil || len(obj.sealed) == 0 {
			return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
		}
		blob, err = s.wrapSealed(parent, obj.Public, auth, obj.sealed)
		if err != nil {
			return nil, nil, err
		}
	} else {
		if obj.Priv == nil || len(obj.sealed) != 0 {
			return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
		}
		blob, err = s.encodePrivate(obj.Public, obj.Priv, auth, nil, parent)
		if err != nil {
			return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: wrapping private area: %v", err)
		}
	}

	var w wire.Writer
	w.TPM2B(blob)
	return nil, w.Bytes(), nil
}

// cmdNVChangeAuth implements TPM2_NV_ChangeAuth (Part 3 §31.15).
// Requires ADMIN policy authorization. Changing authValue preserves the index
// data and public Name.
func cmdNVChangeAuth(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	n := s.device.nv.lookup(c.handles[0])
	if n == nil || n.Public == nil || n.Public.NVIndex != tpm2.TPMIRHNVIndex(c.handles[0]) {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	auth, err := wire.ReadAuthValue(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := checkAuthSize(auth, n.Public.NameAlg); err != nil {
		return nil, nil, err
	}
	n.Auth = auth
	c.sessions[0].responseAuthValue = n.Auth
	return nil, nil, nil
}
