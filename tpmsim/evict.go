package tpmsim

import (
	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// maxPersistentObjects is the simulator’s persistent-object capacity.
const maxPersistentObjects = 64

// persistentPlatformSplit starts the platform half of the persistent range.
const persistentPlatformSplit tpm2.TPMHandle = 0x81800000

// cmdEvictControl implements TPM2_EvictControl (Part 3 §28.5).
// An existing persistent handle selects eviction. A transient handle selects installation.
func cmdEvictControl(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	auth, objectHandle := c.handles[0], c.handles[1]
	if auth != tpm2.TPMRHOwner && auth != tpm2.TPMRHPlatform {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	obj, err := s.objectAt(objectHandle, 2)
	if err != nil {
		return nil, nil, err
	}
	target := tpm2.TPMHandle(c.p.U32())
	if c.p.Err() != nil {
		return nil, nil, c.p.Err()
	}
	if c.p.Remaining() != 0 {
		return nil, nil, wire.Errorf(tpm2.TPMRCCommandSize, "tpmsim: trailing EvictControl parameters")
	}

	if target>>24 != 0x81 {
		return nil, nil, wire.ParamError(tpm2.TPMRCValue, 1)
	}
	if _, persistent := s.device.persistent[objectHandle]; persistent {
		if auth == tpm2.TPMRHOwner &&
			(objectHandle >= persistentPlatformSplit || obj.Hierarchy == tpm2.TPMRHPlatform) {
			return nil, nil, wire.HandleError(tpm2.TPMRCHierarchy, 2)
		}
		if target != objectHandle {
			return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 2)
		}
		s.obs.traceFlushedObject(obj)
		delete(s.device.persistent, objectHandle)
		return nil, nil, nil
	}

	if obj.Hierarchy == tpm2.TPMRHNull || obj.clearOnStart || obj.Public.ObjectAttributes.STClear ||
		(obj.Priv == nil && obj.sealed == nil) {
		return nil, nil, wire.HandleError(tpm2.TPMRCAttributes, 2)
	}
	platform := auth == tpm2.TPMRHPlatform
	if platform != (obj.Hierarchy == tpm2.TPMRHPlatform) {
		return nil, nil, wire.HandleError(tpm2.TPMRCHierarchy, 2)
	}
	if platform != (target >= persistentPlatformSplit) {
		return nil, nil, wire.ParamError(tpm2.TPMRCRange, 1)
	}
	if _, occupied := s.device.persistent[target]; occupied {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVDefined, "tpmsim: persistent handle 0x%x is occupied", uint32(target))
	}
	if len(s.device.persistent) >= maxPersistentObjects {
		return nil, nil, wire.Errorf(tpm2.TPMRCNVSpace, "tpmsim: no persistent object space")
	}
	// Key material and public attributes are immutable. Only the handle
	// and observation lifetime change when making a persistent copy.
	cp := *obj
	cp.Handle = target
	cp.Lifetime = s.obs.assignLifetime()
	s.device.persistent[target] = &cp
	s.obs.traceAllocatedObject(&cp)
	return nil, nil, nil
}
