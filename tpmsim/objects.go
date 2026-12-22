package tpmsim

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"strconv"

	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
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
	pub, err := c.p.Public()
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
	if err := schemeChecks(pub, 2); err != nil {
		return nil, nil, err
	}
	if err := checkAuthSize(auth, pub.NameAlg); err != nil {
		return nil, nil, err
	}
	label := primaryLabel(pub, data)
	priv, err := s.newKeyFromTemplateSeed(pub, label, seed)
	if err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: %v", err)
	}
	if err := fillUnique(pub, priv); err != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCValue, "tpmsim: %v", err)
	}
	obj, err := s.addObject(pub, priv, auth, 0, h)
	if err != nil {
		return nil, nil, err
	}
	hierName := handleName(h)
	creationData, creationHash := s.creationData(creationPCR, tpm2.TPMAlgNull, hierName, hierName, outsideInfo)
	var w wire.Writer
	w.U32(uint32(obj.Handle))
	w.Public(pub)
	w.TPM2B(creationData)
	w.TPM2B(creationHash)
	w.U16(uint16(tpm2.TPMSTCreation))
	w.U32(uint32(h))
	w.TPM2B(s.creationTicket(h, obj.Name, creationHash))
	w.TPM2B(obj.Name)
	return w.Bytes()[:4], w.Bytes()[4:], nil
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
	pub, err := c.p.Public()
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
	if err := schemeChecks(pub, 2); err != nil {
		return nil, nil, err
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing Create parameters")
	}
	if err := checkAuthSize(auth, pub.NameAlg); err != nil {
		return nil, nil, err
	}
	privBlob, err := s.createChild(c.req.Seq, parent, pub, auth, data)
	if err != nil {
		return nil, nil, err
	}
	parentQN := parent.Name
	if s.profile.platform {
		parentQN = parent.QualifiedName
	}
	creationData, creationHash := s.creationData(creationPCR, parent.Public.NameAlg, parent.Name, parentQN, outsideInfo)
	var childName []byte
	if s.profile.platform {
		childName, err = objectName(pub)
		if err != nil {
			return nil, nil, err
		}
	}
	s.obs.traceCreatedObject(pub, parent.Lifetime)
	// The private area is opaque to callers: it round-trips through Load.

	var w wire.Writer
	w.TPM2B(privBlob)
	w.Public(pub)
	w.TPM2B(creationData)
	w.TPM2B(creationHash)
	w.U16(uint16(tpm2.TPMSTCreation))
	w.U32(uint32(parent.Hierarchy))
	w.TPM2B(s.creationTicket(parent.Hierarchy, childName, creationHash))
	return nil, w.Bytes(), nil
}

// createChild fills the public unique field and returns a private envelope.
func (s *TPM) createChild(seq uint64, parent *object, pub *tpm2.TPMTPublic, auth, data []byte) ([]byte, error) {
	if parent.Public.Type == tpm2.TPMAlgKeyedHash {
		return nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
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
	pub, err := c.p.Public()
	if err != nil {
		return nil, nil, err
	}
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if err := schemeChecks(pub, 2); err != nil {
		return nil, nil, err
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing Load parameters")
	}
	if parent.Public.Type == tpm2.TPMAlgKeyedHash {
		return nil, nil, wire.HandleError(tpm2.TPMRCType, 1)
	}
	var priv crypto.Signer
	var auth, sealed []byte
	if pub.Type == tpm2.TPMAlgKeyedHash {
		if !s.profile.platform {
			return nil, nil, wire.ParamError(tpm2.TPMRCType, 2)
		}
		auth, sealed, err = s.loadSealed(parent, pub, privBlob)
		if err != nil {
			return nil, nil, err
		}
	} else {
		priv, auth, _, err = s.decodePrivate(privBlob, pub, parent)
		if err != nil {
			return nil, nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
		}
	}
	obj, err := s.addObject(pub, priv, auth, c.handles[0], parent.Hierarchy)
	if err != nil {
		return nil, nil, err
	}
	obj.sealed = sealed
	var w wire.Writer
	w.U32(uint32(obj.Handle))
	w.TPM2B(obj.Name)
	return w.Bytes()[:4], w.Bytes()[4:], nil
}

// cmdFlushContext implements TPM2_FlushContext (Part 3 §28.4).
// Release a loaded object, a session or a saved reservation. The handle is a parameter.
func cmdFlushContext(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	// flushHandle is a parameter. TPM2_FlushContext has no handle area.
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
// Return the public area, Name and profile-specific Qualified Name.
func cmdReadPublic(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	obj, err := s.objectAt(c.handles[0], 1)
	if err != nil {
		return nil, nil, err
	}
	var w wire.Writer
	w.Public(obj.Public)
	w.TPM2B(obj.Name)
	w.TPM2B(obj.QualifiedName)
	return nil, w.Bytes(), nil
}

// This file owns object allocation and object lookup. The private-area codec
// lives in private_area.go; it is simulator-local rather than the
// specification's TPM2B_PRIVATE and does not round-trip with real hardware.

// hierarchySeed returns the primary seed of a hierarchy handle.
func (s *TPM) hierarchySeed(h tpm2.TPMHandle) ([]byte, bool) {
	switch h {
	case tpm2.TPMRHEndorsement:
		return s.device.seeds.Endorsement, true
	case tpm2.TPMRHOwner:
		return s.device.seeds.Owner, true
	case tpm2.TPMRHPlatform:
		return s.device.seeds.Platform, true
	case tpm2.TPMRHNull:
		// The null hierarchy seed is the transient null seed, drawn fresh at
		// every clear start.
		return s.startup.nullSeed, true
	}
	return nil, false
}

// newKeyFromTemplate derives or generates the private key for tmpl.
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

// lookupObject is shared by authorization, command execution and observation.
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

// addObject prepares a transient object for the resolved parent and installs
// it in the lowest free transient slot, as the reference's FindEmptyObjectSlot
// does.
func (s *TPM) addObject(pub *tpm2.TPMTPublic, priv crypto.Signer, auth []byte, parent, hierarchy tpm2.TPMHandle) (*object, error) {
	handle, ok := s.startup.objects.allocate(s.cfg.maxObjects)
	if !ok {
		return nil, wire.Errorf(tpm2.TPMRCObjectMemory, "tpmsim: no transient object slots")
	}
	name, err := objectName(pub)
	if err != nil {
		return nil, wire.Errorf(tpm2.TPMRCHash, "tpmsim: naming object: %v", err)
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
		qn, err = qualifiedName(pub.NameAlg, parentQN, name)
		if err != nil {
			return nil, err
		}
	}
	o := &object{
		clearOnStart:   pub.ObjectAttributes.STClear || (parentObj != nil && parentObj.clearOnStart),
		Public:         pub,
		Area:           tpm2.Marshal(*pub),
		Name:           name,
		QualifiedName:  qn,
		Auth:           auth,
		Priv:           priv,
		Parent:         parent,
		Hierarchy:      hierarchy,
		ParentLifetime: parentLifetime,
	}
	s.installTransient(handle, o)
	return o, nil
}

// installTransient publishes a fully prepared object in a free slot.
// Even a restored copy gets its own observation lifetime.
func (s *TPM) installTransient(handle tpm2.TPMHandle, o *object) {
	o.Handle = handle
	o.Lifetime = s.obs.assignLifetime()
	s.startup.objects.install(handle, o)
	s.obs.traceAllocatedObject(o)
}

// creationData builds a TPMS_CREATION_DATA and its hash. parentNameAlg is
// TPM_ALG_NULL when the parent is a hierarchy, as the reference reports it.
func (s *TPM) creationData(sel tpm2.TPMLPCRSelection, parentNameAlg tpm2.TPMAlgID, parentName, parentQualifiedName, outsideInfo []byte) ([]byte, []byte) {
	var w wire.Writer
	w.U32(uint32(len(sel.PCRSelections)))
	for _, one := range sel.PCRSelections {
		w.U16(uint16(one.Hash))
		w.U8(uint8(len(one.PCRSelect)))
		w.Raw(one.PCRSelect)
	}
	w.TPM2B(s.startup.pcr.digestFor(sel, tpm2.TPMAlgSHA256))
	w.U8(1) // locality 0
	w.U16(uint16(parentNameAlg))
	w.TPM2B(parentName)
	w.TPM2B(parentQualifiedName)
	w.TPM2B(outsideInfo)
	body := w.Bytes()
	return body, tpmalg.Digest(tpm2.TPMAlgSHA256, body)
}
