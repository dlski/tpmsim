package tpmsim

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"strconv"

	tpmalg "github.com/dlski/tpmsim/tpmsim/internal/alg"
	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdCreatePrimary implements TPM2_CreatePrimary (Part 3 §24.1).
// Derive the primary from its hierarchy and template, then allocate a transient handle.
func cmdCreatePrimary(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	h := c.handles[0]
	seed, ok := s.hierarchySeed(h)
	if !ok {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	auth, data, err := wire.ParseSensitiveCreate(c.p)
	if err != nil {
		return nil, nil, err
	}
	area, err := s.readPublic(c.p)
	if err != nil {
		return nil, nil, err
	}
	outsideInfo := append([]byte(nil), c.p.TPM2B()...)
	creationPCR, err := wire.ParsePCRSelection(c.p, 4)
	if err != nil {
		return nil, nil, err
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := schemeChecks(area.header, 2); err != nil {
		return nil, nil, err
	}
	if err := checkAuthSize(auth, area.header.NameAlg); err != nil {
		return nil, nil, err
	}
	var obj *object
	if area.isDSA() {
		obj, err = generateDSA(area.dsa, nil, seed, "primary", data)
	} else if area.isKEM() {
		obj, err = generateKEM(area.kem, nil, seed, "primary", data)
	} else {
		obj, err = s.createClassicalPrimary(area.header, seed, data)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := s.prepareObject(obj, auth, 0, h); err != nil {
		return nil, nil, err
	}
	hierName := handleName(h)
	creationData, creationHash := s.creationData(area.header.NameAlg, creationPCR, tpm2.TPMAlgNull, hierName, hierName, outsideInfo)
	var w wire.Writer
	w.U32(uint32(obj.Handle))
	w.TPM2B(obj.Area)
	w.TPM2B(creationData)
	w.TPM2B(creationHash)
	w.U16(uint16(tpm2.TPMSTCreation))
	w.U32(uint32(h))
	w.TPM2B(s.creationTicket(h, obj.Name, creationHash))
	w.TPM2B(obj.Name)
	return s.publishLoadedObject(c, obj, w.Bytes())
}

// cmdCreate implements TPM2_Create (Part 3 §12.1).
// Wrap the child for this parent without consuming a loaded object slot.
func cmdCreate(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	parent, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	auth, data, err := wire.ParseSensitiveCreate(c.p)
	if err != nil {
		return nil, nil, err
	}
	area, err := s.readPublic(c.p)
	if err != nil {
		return nil, nil, err
	}
	outsideInfo := append([]byte(nil), c.p.TPM2B()...)
	creationPCR, err := wire.ParsePCRSelection(c.p, 4)
	if err != nil {
		return nil, nil, err
	}
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if err := schemeChecks(area.header, 2); err != nil {
		return nil, nil, err
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing Create parameters")
	}
	if err := checkAuthSize(auth, area.header.NameAlg); err != nil {
		return nil, nil, err
	}
	if !parent.storageParent() {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	child, err := s.prepareChild(c.req.Seq, parent, area, auth, data)
	if err != nil {
		return nil, nil, err
	}
	parentQN := parent.Name
	if s.profile.platform {
		parentQN = parent.QualifiedName
	}
	creationData, creationHash := s.creationData(area.header.NameAlg, creationPCR, parent.Public.NameAlg, parent.Name, parentQN, outsideInfo)
	var w wire.Writer
	w.TPM2B(child.private)
	w.TPM2B(child.area)
	w.TPM2B(creationData)
	w.TPM2B(creationHash)
	w.U16(uint16(tpm2.TPMSTCreation))
	w.U32(uint32(parent.Hierarchy))
	w.TPM2B(s.creationTicket(parent.Hierarchy, child.name, creationHash))
	if err := s.checkResponseSize(c, len(w.Bytes())); err != nil {
		return nil, nil, err
	}
	if s.profile.platform {
		s.obs.traceChildName(child.name, parent.Lifetime)
	} else {
		s.obs.traceCreatedObject(area.header, parent.Lifetime)
	}
	return nil, w.Bytes(), nil
}

type wrappedChild struct {
	private, area, name []byte
}

func (s *TPM) prepareChild(seq uint64, parent *object, area publicArea, auth, data []byte) (wrappedChild, error) {
	if area.isKEM() || area.isDSA() {
		child, err := s.createMLChild(seq, parent, area, data)
		if err != nil {
			return wrappedChild{}, err
		}
		blob, err := s.wrapKey(parent, child.Area, child.mlSeed(), auth, nil)
		return wrappedChild{private: blob, area: child.Area, name: child.Name}, err
	}
	blob, err := s.createChild(seq, parent, area.header, auth, data)
	if err != nil {
		return wrappedChild{}, err
	}
	out := wrappedChild{private: blob, area: area.bytes()}
	if s.profile.platform {
		out.name, err = objectName(area.header)
	}
	return out, err
}

// createChild fills the public unique field and returns a private envelope.
func (s *TPM) createChild(seq uint64, parent *object, pub *tpm2.TPMTPublic, auth, data []byte) ([]byte, error) {
	if s.profile.platform && pub.Type == tpm2.TPMAlgKeyedHash {
		if isHMACPublic(pub) {
			return s.createHMAC(parent, pub, auth, data)
		}
		return s.seal(parent, pub, auth, data)
	}
	label := "tpmsim/object/" + strconv.FormatUint(seq, 10)
	priv, err := s.newKeyFromTemplate(pub, label)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: %v", err)
	}
	if err := fillUnique(pub, priv); err != nil {
		return nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: %v", err)
	}
	blob, err := s.encodePrivate(pub, priv, auth, data, parent)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: wrapping private area: %v", err)
	}
	return blob, nil
}

// cmdLoad implements TPM2_Load (Part 3 §12.2).
// Check the parent binding and private area before assigning a transient handle.
func cmdLoad(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	parent, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	privBlob := append([]byte(nil), c.p.TPM2B()...)
	area, err := s.readPublic(c.p)
	if err != nil {
		return nil, nil, err
	}
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if err := schemeChecks(area.header, 2); err != nil {
		return nil, nil, err
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing Load parameters")
	}
	if !parent.storageParent() {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	var obj *object
	if area.isKEM() || area.isDSA() {
		obj, err = s.loadMLChild(parent, area, privBlob)
	} else {
		obj, err = s.loadClassicalChild(parent, area.header, privBlob)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := s.prepareObject(obj, obj.Auth, c.handles[0], parent.Hierarchy); err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.U32(uint32(obj.Handle))
	w.TPM2B(obj.Name)
	return s.publishLoadedObject(c, obj, w.Bytes())
}

// cmdFlushContext implements TPM2_FlushContext (Part 3 §28.4).
// The flush handle is a parameter, outside the handle area.
func cmdFlushContext(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if len(c.params) != 4 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: expected one flushHandle")
	}
	h := c.p.Handle()
	if o := s.startup.objects.remove(h); o != nil {
		s.obs.traceFlushedObject(o)
		return nil, nil, nil
	}
	if reserved, saved := s.startup.contexts.saved[h]; saved {
		s.obs.traceContext(traceEffectContextReleased, h, reserved.lifetime)
		delete(s.startup.contexts.saved, h)
		return nil, nil, nil
	}
	if sess := s.startup.sessions.remove(h); sess != nil {
		s.obs.traceFlushedSession(sess)
		return nil, nil, nil
	}
	return nil, nil, wire.ParamError(tpm2.TPMRCHandle, 1)
}

// cmdReadPublic implements TPM2_ReadPublic (Part 3 §12.4).
func cmdReadPublic(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.TPM2B(obj.Area)
	w.TPM2B(obj.Name)
	w.TPM2B(obj.QualifiedName)
	return nil, w.Bytes(), nil
}

func (s *TPM) hierarchySeed(h tpm2.TPMHandle) ([]byte, bool) {
	switch h {
	case tpm2.TPMRHEndorsement:
		return s.device.seeds.Endorsement, true
	case tpm2.TPMRHOwner:
		return s.device.seeds.Owner, true
	case tpm2.TPMRHPlatform:
		return s.device.seeds.Platform, true
	case tpm2.TPMRHNull:
		return s.startup.nullSeed, true
	}
	return nil, false
}

func (s *TPM) newKeyFromTemplate(tmpl *tpm2.TPMTPublic, label string) (crypto.Signer, error) {
	return s.newKeyFromTemplateSeed(tmpl, label, s.cfg.seed)
}

// newKeyFromTemplateSeed derives the key for tmpl from seed under label, or
// generates it from Options.Rand when seed is nil.
func (s *TPM) newKeyFromTemplateSeed(tmpl *tpm2.TPMTPublic, label string, seed []byte) (crypto.Signer, error) {
	kind, err := keyKind(tmpl)
	if err != nil {
		return nil, err
	}
	if seed != nil {
		k, err := DeriveKey(seed, label, kind)
		if err != nil {
			return nil, err
		}
		return k.(crypto.Signer), nil
	}
	switch kind {
	case "RSA-2048", "RSA-3072", "RSA-4096":
		bits, _ := strconv.Atoi(kind[4:])
		return rsa.GenerateKey(s.cfg.rand, bits)
	case "P-256", "P-384", "P-521":
		return ecdsa.GenerateKey(curveByName(kind), s.cfg.rand)
	}
	return nil, errors.New("unsupported key kind " + kind)
}

func (s *TPM) lookupObject(h tpm2.TPMHandle) *object {
	if h>>24 == 0x81 {
		return s.device.persistent[h]
	}
	return s.startup.objects.lookup(h)
}

// objectAt resolves either kind of object and distinguishes a
// loaded object, TPM_RC_REFERENCE_H<n> for an empty slot inside the configured
// range, and TPM_RC_VALUE for a transient slot beyond the configured range.
func (s *TPM) objectAt(h tpm2.TPMHandle, n int) (*object, error) {
	if o := s.lookupObject(h); o != nil {
		return o, nil
	}
	if h>>24 != 0x80 {
		return nil, wire.HandleError(tpm2.TPMRCHandle, n)
	}
	if slot := int(uint32(h) - 0x80000000); slot >= 0 && slot < s.cfg.maxObjects {
		return nil, wire.ReferenceError(n)
	}
	return nil, wire.HandleError(tpm2.TPMRCValue, n)
}

func (s *TPM) createClassicalPrimary(pub *tpm2.TPMTPublic, seed, data []byte) (*object, error) {
	priv, err := s.newKeyFromTemplateSeed(pub, primaryLabel(pub, data), seed)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: %v", err)
	}
	if err := fillUnique(pub, priv); err != nil {
		return nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: %v", err)
	}
	return &object{Public: pub, Area: tpm2.Marshal(*pub), Priv: priv}, nil
}

func (s *TPM) loadClassicalChild(parent *object, pub *tpm2.TPMTPublic, blob []byte) (*object, error) {
	obj := &object{Public: pub, Area: tpm2.Marshal(*pub)}
	var err error
	if pub.Type == tpm2.TPMAlgKeyedHash {
		if !s.profile.platform {
			return nil, wire.ParamError(tpm2.TPMRCType, 2)
		}
		obj.Auth, obj.sealed, err = s.loadSealed(parent, pub, blob)
		if err != nil {
			return nil, err
		}
	} else {
		obj.Priv, obj.Auth, _, err = s.decodePrivate(blob, pub, parent)
		if err != nil {
			return nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
		}
	}
	return obj, nil
}

func (s *TPM) prepareObject(o *object, auth []byte, parent, hierarchy tpm2.TPMHandle) error {
	handle, ok := s.startup.objects.allocate(s.cfg.maxObjects)
	if !ok {
		return wire.Errorf(tpm2.TPMRCObjectMemory, "tpmsim: no transient object slots")
	}
	pub := o.Public
	var err error
	if o.Name == nil {
		o.Name, err = objectName(pub)
		if err != nil {
			return wire.Errorf(tpm2.TPMRCHash, "tpmsim: naming object: %v", err)
		}
	}
	parentLifetime := uint64(0)
	var parentObj *object
	if parent != 0 {
		parentObj = s.lookupObject(parent)
		if parentObj != nil {
			parentLifetime = parentObj.Lifetime
		}
	}
	var qn []byte
	if s.profile.platform {
		var parentQN []byte
		if parent == 0 {
			parentQN = handleName(hierarchy)
		} else if parentObj != nil {
			parentQN = parentObj.QualifiedName
		}
		qn, err = qualifiedName(pub.NameAlg, parentQN, o.Name)
		if err != nil {
			return err
		}
	}
	o.clearOnStart = pub.ObjectAttributes.STClear || (parentObj != nil && parentObj.clearOnStart)
	o.QualifiedName = qn
	o.Auth = auth
	o.Parent = parent
	o.Hierarchy = hierarchy
	o.ParentLifetime = parentLifetime
	o.Handle = handle
	return nil
}

// The response starts with the assigned handle. Publish its lifetime only
// once the caller can receive the entire result.
func (s *TPM) publishLoadedObject(c *cmdCtx, obj *object, response []byte) ([]byte, []byte, error) {
	if err := s.checkResponseSize(c, len(response)); err != nil {
		return nil, nil, err
	}
	s.installTransient(obj.Handle, obj)
	return response[:4], response[4:], nil
}

// installTransient publishes a fully prepared object in a free slot.
// Even a restored copy gets its own observation lifetime.
func (s *TPM) installTransient(handle tpm2.TPMHandle, o *object) {
	o.Handle = handle
	o.Lifetime = s.obs.assignLifetime()
	s.startup.objects.install(handle, o)
	s.obs.traceAllocatedObject(o)
}

// creationData uses TPM_ALG_NULL for parentNameAlg when the parent is a
// hierarchy.
func (s *TPM) creationData(nameAlg tpm2.TPMAlgID, sel tpm2.TPMLPCRSelection, parentNameAlg tpm2.TPMAlgID, parentName, parentQualifiedName, outsideInfo []byte) ([]byte, []byte) {
	var w wire.Writer
	w.U32(uint32(len(sel.PCRSelections)))
	for _, one := range sel.PCRSelections {
		w.U16(uint16(one.Hash))
		w.U8(uint8(len(one.PCRSelect)))
		w.Raw(one.PCRSelect)
	}
	// Retain the original SHA-256 creation encoding on legacy profiles.
	if !s.profile.creationUsesNameAlg {
		nameAlg = tpm2.TPMAlgSHA256
	}
	if s.profile.creationUsesNameAlg && len(sel.PCRSelections) == 0 {
		w.TPM2B(nil)
	} else {
		w.TPM2B(s.startup.pcr.digestFor(sel, nameAlg))
	}
	w.U8(1) // locality 0
	w.U16(uint16(parentNameAlg))
	w.TPM2B(parentName)
	w.TPM2B(parentQualifiedName)
	w.TPM2B(outsideInfo)
	body := w.Bytes()
	return body, tpmalg.Digest(nameAlg, body)
}
