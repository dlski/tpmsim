package tpmsim

import (
	tpmalg "example.org/tpmsim/internal/alg"
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// cmdNVDefineSpace implements TPM2_NV_DefineSpace (Part 3 §31.3).
// Validate the public definition before installing the index with WRITTEN clear.
func cmdNVDefineSpace(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	h := c.handles[0]
	if h != tpm2.TPMRHOwner && h != tpm2.TPMRHPlatform {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	auth, err := wire.ReadAuthValue(c.p, 1)
	if err != nil {
		return nil, nil, err
	}
	pub, err := wire.ParseNVPublic(c.p)
	if err != nil {
		return nil, nil, err
	}
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if pub.DataSize > maxNVIndexSize {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 2)
	}
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	// An authPolicy is a NameAlg-sized digest when present, and the trimmed
	// authorization value cannot exceed that digest size.
	if authPolicySize := tpmalg.DigestSize(pub.NameAlg); authPolicySize != 0 {
		if n := len(pub.AuthPolicy.Buffer); n != 0 && n != authPolicySize {
			return nil, nil, wire.ParamError(tpm2.TPMRCSize, 2)
		}
		if err := checkAuthSize(auth, pub.NameAlg); err != nil {
			return nil, nil, err
		}
	}
	// Status is set by writes and lock commands in both profiles.
	if a := pub.Attributes; a.Written || a.ReadLocked || a.WriteLocked {
		return nil, nil, wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	if s.profile.platform {
		// The creator selects the deletion authority: platform-created indices
		// carry PLATFORMCREATE, and POLICY_DELETE is reserved for platform use.
		if pub.Attributes.PlatformCreate != (h == tpm2.TPMRHPlatform) ||
			(pub.Attributes.PolicyDelete && !pub.Attributes.PlatformCreate) {
			return nil, nil, wire.ParamError(tpm2.TPMRCAttributes, 2)
		}
		if err := validateNVDefinition(pub); err != nil {
			return nil, nil, err
		}
	} else if pub.Attributes.NT != tpm2.TPMNTOrdinary || pub.Attributes.PolicyDelete {
		// The enrollment profile has no NV_UndefineSpaceSpecial, so it cannot
		// create an index that could only be deleted through that command.
		return nil, nil, wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	if s.device.nv.lookup(pub.NVIndex) != nil {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVDefined, "tpmsim: NV index 0x%x is already defined", uint32(pub.NVIndex))
	}
	area := &nvArea{
		origin: nvCommandDefined,
		Index:  pub.NVIndex,
		Public: pub,
		Data:   make([]byte, pub.DataSize),
		Auth:   auth,
	}
	s.device.nv.define(area)
	s.obs.traceNVDefined(area)
	return nil, nil, nil
}

// validateNVDefinition checks platform index types and startup rules.
// A counter must survive Startup(CLEAR).
func validateNVDefinition(pub *tpm2.TPMSNVPublic) error {
	a := pub.Attributes
	if pub.NVIndex>>24 != 0x01 {
		return wire.ParamError(tpm2.TPMRCHandle, 2)
	}
	if tpmalg.DigestSize(pub.NameAlg) == 0 {
		return wire.ParamError(tpm2.TPMRCHash, 2)
	}
	if a.ClearSTClear && (a.WriteDefine || a.NT == tpm2.TPMNTCounter) {
		return wire.ParamError(tpm2.TPMRCAttributes, 2)
	}
	return nvSpecialDefinitionValid(pub)
}

// platformCreated also covers provisioned certificates in legacy images
// whose public area predates PLATFORMCREATE. Their Names must stay unchanged.
func (n *nvArea) platformCreated() bool {
	return n.Public.Attributes.PlatformCreate || n.origin == nvProvisionedEK
}

// cmdNVUndefineSpace implements TPM2_NV_UndefineSpace (Part 3 §31.4).
// The hierarchy controls deletion independently of the read and write permissions.
// POLICY_DELETE indices are exclusive to NV_UndefineSpaceSpecial, and owner
// authority cannot delete a platform-created index.
func cmdNVUndefineSpace(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := platformExactParams(c, 0); err != nil {
		return nil, nil, err
	}
	n := s.device.nv.lookup(c.handles[1])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	authority := c.handles[0]
	if authority != tpm2.TPMRHOwner && authority != tpm2.TPMRHPlatform {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	if n.Public.Attributes.PolicyDelete {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 2)
	}
	if n.platformCreated() && authority != tpm2.TPMRHPlatform {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVAuthorization, "tpmsim: NV index 0x%x was platform created", uint32(n.Index))
	}
	s.obs.traceNVUndefined(n)
	s.device.nv.remove(n.Index)
	return nil, nil, nil
}

// cmdNVUndefineSpaceSpecial implements TPM2_NV_UndefineSpaceSpecial (Part 3 §31.5).
// Handle 0 is the NV index whose ADMIN policy authorizes deletion; handle 1 is
// the platform hierarchy. Only a platform-created POLICY_DELETE index qualifies.
func cmdNVUndefineSpaceSpecial(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if c.handles[0]>>24 != 0x01 {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 1)
	}
	if c.handles[1] != tpm2.TPMRHPlatform {
		return nil, nil, wire.HandleError(tpm2.TPMRCValue, 2)
	}
	if err := platformExactParams(c, 0); err != nil {
		return nil, nil, err
	}
	n := s.device.nv.lookup(c.handles[0])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	if !n.Public.Attributes.PolicyDelete || !n.Public.Attributes.PlatformCreate {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 1)
	}
	s.obs.traceNVUndefined(n)
	s.device.nv.remove(n.Index)
	// The deleted index contributes an empty authValue. The platform
	// authorization in the second slot still uses its own credential.
	c.sessions[0].responseAuthValue = nil
	return nil, nil, nil
}

// cmdNVWrite implements TPM2_NV_Write (Part 3 §31.7).
// Ordinary writes may update a range. Special index types have their own update rules.
func cmdNVWrite(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	n := s.device.nv.lookup(c.handles[1])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	data := c.p.TPM2B()
	// On the platform profile, decode the TPM2B_MAX_NV_BUFFER bound
	// before checking the configured transfer limit. Enrollment retains
	// its original VALUE response for both limits.
	if s.profile.platform && len(data) > maxNVBuffer {
		return nil, nil, wire.ParamError(tpm2.TPMRCSize, 1)
	}
	offset := int(c.p.U16())
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvWrite); err != nil {
		return nil, nil, err
	}
	// Part 3 §31.7 rejects this operation after permission and lock checks.
	// Both software references return the base code without a handle selector.
	if n.Public.Attributes.NT != tpm2.TPMNTOrdinary {
		return nil, nil, wire.Errorf(tpm2.TPMRCAttributes, "tpmsim: use the index-specific update command")
	}
	if len(data) > s.profile.nvBufferMax {
		// A smaller profile limit applies to a well-formed buffer.
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if offset > int(n.Public.DataSize) {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	if offset+len(data) > int(n.Public.DataSize) || (n.Public.Attributes.WriteAll && len(data) != len(n.Data)) {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVRange, "tpmsim: write of %d bytes at %d exceeds NV index 0x%x", len(data), offset, uint32(n.Index))
	}
	s.writeNV(n, offset, data)
	return nil, nil, nil
}

// write applies an already validated range to this area. WRITTEN is part of
// the public area, so the first write also changes the index Name.
func (n *nvArea) write(offset int, data []byte) {
	copy(n.Data[offset:], data)
	n.Written = true
	n.Public.Attributes.Written = true
}

// writeNV commits one validated write from any NV command through the store,
// then records its single observation effect.
func (s *TPM) writeNV(n *nvArea, offset int, data []byte) {
	s.device.nv.write(n, offset, data)
	s.obs.traceNVWritten(n.Index, offset, len(data))
}

// maxNVIndexSize is TPM_PT_NV_INDEX_MAX. maxNVBuffer is the default
// TPM_PT_NV_BUFFER_MAX and the largest profile NVBufferMax accepted.
const (
	maxNVIndexSize = 2048
	maxNVBuffer    = 1024
)

// nvView returns the NV area as this command sees it: the stored area, or the
// substituted certificate the fault engine chose for this command. The stored
// area is never modified.
func (c *cmdCtx) nvView(s *TPM, idx tpm2.TPMHandle) *nvArea {
	n := s.device.nv.lookup(idx)
	if n == nil || c.substitute == nil || n.origin != nvProvisionedEK {
		return n
	}
	v := *n
	v.Data = c.substitute
	p := *n.Public
	p.DataSize = uint16(len(c.substitute))
	v.Public = &p
	return &v
}

// cmdNVRead implements TPM2_NV_Read (Part 3 §31.13).
// Apply the command-local certificate view before checking the requested range.
func cmdNVRead(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	n := c.nvView(s, c.handles[1])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
	}
	size := int(c.p.U16())
	offset := int(c.p.U16())
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	if err := c.nvAccess(s.profile, 0, n, nvRead); err != nil {
		return nil, nil, err
	}
	if !n.Written {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVUninitialized, "tpmsim: NV index 0x%x is not written", uint32(n.Index))
	}
	if size > s.profile.nvBufferMax {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if offset > int(n.Public.DataSize) {
		if s.profile.nvReadOffsetRangeError && n.Public.Attributes.NT == tpm2.TPMNTOrdinary {
			return nil, nil, wire.Errorf(tpm2.TPMRCNVRange, "tpmsim: read offset %d exceeds NV index 0x%x", offset, uint32(n.Index))
		}
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 2)
	}
	if offset+size > int(n.Public.DataSize) {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVRange, "tpmsim: read of %d bytes at %d exceeds NV index 0x%x", size, offset, uint32(n.Index))
	}
	var w wire.Writer
	w.TPM2B(n.Data[offset : offset+size])
	return nil, w.Bytes(), nil
}

// cmdNVReadPublic implements TPM2_NV_ReadPublic (Part 3 §31.6).
// Marshal the same public area used to compute the current Name.
func cmdNVReadPublic(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	n := c.nvView(s, c.handles[0])
	if n == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	var w wire.Writer
	w.TPM2B(tpm2.Marshal(*n.Public))
	w.TPM2B(nvName(n))
	return nil, w.Bytes(), nil
}

// nvDirection names the operation a permission check covers.
type nvDirection uint8

const (
	nvRead nvDirection = iota
	nvWrite
)

// permits checks the direction-specific attributes for an ordinary credential.
// Policy access is decided against POLICYREAD or POLICYWRITE during authorization.
func (n *nvArea) permits(authority tpm2.TPMHandle, dir nvDirection) bool {
	a := n.Public.Attributes
	switch authority {
	case tpm2.TPMRHOwner:
		return dir == nvRead && a.OwnerRead || dir == nvWrite && a.OwnerWrite
	case tpm2.TPMRHPlatform, tpm2.TPMRHPlatformNV:
		return dir == nvRead && a.PPRead || dir == nvWrite && a.PPWrite
	case n.Index:
		return dir == nvRead && a.AuthRead || dir == nvWrite && a.AuthWrite
	}
	return false
}

// Lock commands check permission even when the index is already locked.
func (c *cmdCtx) nvPermission(slot int, n *nvArea, dir nvDirection) error {
	h := c.handles[slot]
	if h == n.Index && slot < len(c.sessions) && c.sessions[slot].policyAuthorized {
		return nil
	}
	if !n.permits(h, dir) {
		return wire.Errorf(tpm2.TPMRCNVAuthorization, "tpmsim: NV index 0x%x does not allow this authorization", uint32(n.Index))
	}
	return nil
}

// nvAccess applies the profile's lock rule before permission. Command handlers
// retain the error position and the decision to use this or nvPermission.
func (c *cmdCtx) nvAccess(profile Profile, slot int, n *nvArea, dir nvDirection) error {
	if profile.platform {
		if dir == nvRead && n.readLocked() {
			return wire.Errorf(tpm2.TPMRCNVLocked, "tpmsim: NV index 0x%x is read locked", uint32(n.Index))
		}
		if dir == nvWrite && n.writeLocked() {
			return wire.Errorf(tpm2.TPMRCNVLocked, "tpmsim: NV index 0x%x is write locked", uint32(n.Index))
		}
	}
	return c.nvPermission(slot, n, dir)
}

// nvName computes the Name of an NV index: nameAlg ‖ H(TPMS_NV_PUBLIC).
func nvName(n *nvArea) []byte {
	alg := n.Public.NameAlg
	buf := append([]byte(nil), byte(alg>>8), byte(alg))
	buf = append(buf, tpmalg.Digest(alg, tpm2.Marshal(*n.Public))...)
	return buf
}
