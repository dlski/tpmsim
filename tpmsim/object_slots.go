package tpmsim

import (
	"iter"
	"maps"

	"github.com/google/go-tpm/tpm2"
)

// objectSlots owns the loaded transient object namespace shared by keys and
// sequences. Persistent handles live in device.persistent and never consume
// these slots. The zero value is an empty namespace; installation initializes
// the map lazily.
type objectSlots struct {
	entries map[tpm2.TPMHandle]*object
}

func newObjectSlots() objectSlots {
	return objectSlots{entries: make(map[tpm2.TPMHandle]*object)}
}

// lookup returns the live transient object at h, or nil when the slot is empty.
func (st *objectSlots) lookup(h tpm2.TPMHandle) *object {
	return st.entries[h]
}

// objectSlotInRange distinguishes a missing transient slot from a wrong handle type.
func objectSlotInRange(h tpm2.TPMHandle, maxSlots int) bool {
	return h>>24 == 0x80 && int(h&0xffffff) < maxSlots
}

// allocate returns the lowest free transient handle in the configured range.
// It does not reserve the slot; the caller installs the prepared resource.
func (st *objectSlots) allocate(maxSlots int) (tpm2.TPMHandle, bool) {
	for slot := 0; slot < maxSlots; slot++ {
		h := tpm2.TPMHandle(0x80000000 + slot)
		if st.entries[h] == nil {
			return h, true
		}
	}
	return 0, false
}

// install publishes an already prepared transient object at h.
func (st *objectSlots) install(h tpm2.TPMHandle, o *object) {
	if st.entries == nil {
		st.entries = make(map[tpm2.TPMHandle]*object)
	}
	st.entries[h] = o
}

// remove deletes h and returns the removed resource, preserving its old
// observation lifetime for the caller to report.
func (st *objectSlots) remove(h tpm2.TPMHandle) *object {
	o := st.entries[h]
	delete(st.entries, h)
	return o
}

func (st *objectSlots) count() int { return len(st.entries) }

// all visits live transient objects under the device lock. Callers sort
// detached output; no slice is allocated for iteration.
func (st *objectSlots) all() iter.Seq[*object] { return maps.Values(st.entries) }

// removeWhere deletes matching objects and yields each removed resource for
// observation. Membership changes before the yield, and iteration allocates no
// intermediate slice.
func (st *objectSlots) removeWhere(match func(*object) bool) iter.Seq[*object] {
	return func(yield func(*object) bool) {
		for h, o := range st.entries {
			if !match(o) {
				continue
			}
			delete(st.entries, h)
			if !yield(o) {
				return
			}
		}
	}
}
