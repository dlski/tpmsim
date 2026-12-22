package tpmsim

import (
	"encoding/binary"
	"iter"
	"maps"

	"example.org/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// nvStore owns the defined NV indices and the greatest counter value ever
// assigned, including indices that have since been undefined. Keeping the map
// and high-water mark together preserves counter history across deletion,
// startup and state-image restore.
type nvStore struct {
	areas      map[tpm2.TPMHandle]*nvArea
	counterMax uint64
}

func newNVStore() nvStore {
	return nvStore{areas: make(map[tpm2.TPMHandle]*nvArea)}
}

// lookup returns the live area for h, or nil when the index is not defined.
func (st *nvStore) lookup(h tpm2.TPMHandle) *nvArea {
	return st.areas[h]
}

// define installs an already validated area.
func (st *nvStore) define(n *nvArea) {
	if st.areas == nil {
		st.areas = make(map[tpm2.TPMHandle]*nvArea)
	}
	st.areas[n.Index] = n
}

// remove deletes the index at h and returns the removed area, if any.
func (st *nvStore) remove(h tpm2.TPMHandle) *nvArea {
	n := st.areas[h]
	delete(st.areas, h)
	return n
}

// all visits live indices under the device lock. Callers sort detached output.
func (st *nvStore) all() iter.Seq[*nvArea] { return maps.Values(st.areas) }

func (st *nvStore) count() int { return len(st.areas) }

// Unwritten counters count as soon as the index is defined.
func (st *nvStore) counterCount() int {
	total := 0
	for _, n := range st.areas {
		if n.Public.Attributes.NT == tpm2.TPMNTCounter {
			total++
		}
	}
	return total
}

// startupClear applies the Startup(CLEAR) rules to every defined index without
// recording effects.
func (st *nvStore) startupClear() {
	for _, n := range st.areas {
		if n == nil || n.Public == nil {
			continue
		}
		n.startupClear()
	}
}

// nextCounter checks for overflow and returns the next value for n before any
// mutation. The caller commits it through writeNV so one observation point
// covers the write.
func (st *nvStore) nextCounter(n *nvArea) (uint64, error) {
	var next uint64
	if !n.Written {
		if st.counterMax == ^uint64(0) {
			return 0, wire.Errorf(tpm2.TPMRCNVRange, "tpmsim: NV counter space is exhausted")
		}
		next = st.counterMax + 1
	} else {
		old := binary.BigEndian.Uint64(n.Data)
		if old == ^uint64(0) {
			return 0, wire.Errorf(tpm2.TPMRCNVRange, "tpmsim: NV index 0x%x counter is at its maximum", uint32(n.Index))
		}
		next = old + 1
	}
	return next, nil
}

// write applies the local area update and advances the counter high-water mark
// when a counter takes its new value. Both parts complete before the caller
// records the single write effect.
func (st *nvStore) write(n *nvArea, offset int, data []byte) {
	n.write(offset, data)
	if n.Public.Attributes.NT == tpm2.TPMNTCounter {
		st.counterMax = max(st.counterMax, binary.BigEndian.Uint64(n.Data))
	}
}
