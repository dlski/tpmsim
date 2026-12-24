package tpmsim

import (
	"fmt"
	"maps"
	"slices"

	"github.com/google/go-tpm/tpm2"
)

// Persistent handles live in device state. Sorting by handle keeps snapshots
// deterministic and makes fresh observation IDs predictable on reopen.
func (s *TPM) savePersistent(img *image) error {
	if len(s.device.persistent) == 0 {
		return nil
	}
	img.Version = persistentImageVersion
	for _, h := range slices.Sorted(maps.Keys(s.device.persistent)) {
		record, err := encodeObject(s.device.persistent[h])
		if err != nil {
			return fmt.Errorf("tpmsim: saving persistent handle %#x: %w", uint32(h), err)
		}
		img.Objects = append(img.Objects, record)
	}
	return nil
}

func (s *TPM) restorePersistent(img *image) error {
	s.device.persistent = make(map[tpm2.TPMHandle]*object)
	if img.Version >= persistentImageVersion && !s.profile.platform {
		return fmt.Errorf("%w: extended state requires WithPlatformCommands", ErrState)
	}
	if len(img.Objects) == 0 && img.CounterMax == 0 {
		return nil
	}
	if !s.profile.platform {
		return fmt.Errorf("%w: persistent handles require WithPlatformCommands", ErrState)
	}
	if img.Version < persistentImageVersion || len(img.Objects) > maxPersistentObjects {
		return fmt.Errorf("%w: invalid persistent object inventory", ErrState)
	}
	for _, record := range img.Objects {
		h := record.Handle
		if h>>24 != 0x81 || s.device.persistent[h] != nil || (h >= persistentPlatformSplit) != (record.Hierarchy == tpm2.TPMRHPlatform) {
			return fmt.Errorf("%w: invalid or duplicate persistent handle %#x", ErrState, uint32(h))
		}
		if !s.profile.families.allowsPublic(record.Public) {
			return fmt.Errorf("%w: disabled key family", ErrState)
		}
		o, err := decodeObject(record)
		if err != nil {
			return fmt.Errorf("%w: persistent object %#x: %v", ErrState, uint32(h), err)
		}
		if o.clearOnStart || o.Hierarchy == tpm2.TPMRHNull {
			return fmt.Errorf("%w: temporary object in persistent storage", ErrState)
		}
		o.Lifetime = s.obs.assignLifetime()
		s.device.persistent[h] = o
	}
	return nil
}
