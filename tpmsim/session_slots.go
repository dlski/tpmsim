package tpmsim

import (
	"iter"
	"maps"

	"github.com/google/go-tpm/tpm2"
)

// The policy handle range is independent of the number of sessions that can be
// loaded at once.
const policySessionHandleLimit = 64

// sessionSlots owns loaded HMAC and policy session membership. Both session
// types share one handle-slot namespace, and saved reservations live in
// contextState. The zero value is empty; installation initializes the map
// lazily.
type sessionSlots struct {
	entries map[tpm2.TPMHandle]*session
}

func newSessionSlots() sessionSlots {
	return sessionSlots{entries: make(map[tpm2.TPMHandle]*session)}
}

func (st *sessionSlots) lookup(h tpm2.TPMHandle) *session {
	return st.entries[h]
}

func (st *sessionSlots) count() int { return len(st.entries) }

func (st *sessionSlots) inRange(h tpm2.TPMHandle) bool {
	return (h>>24 == 0x02 || h>>24 == 0x03) && h&0xffffff < policySessionHandleLimit
}

// allocate finds the lowest slot available in both handle namespaces. A saved
// session reserves its slot even while unloaded. Hold the lock through
// installation.
func (st *sessionSlots) allocate(typ tpm2.TPMSE, saved savedSessions) (tpm2.TPMHandle, bool) {
	for slot := 0; slot < policySessionHandleLimit; slot++ {
		hmacHandle := tpm2.TPMHandle(0x02000000 + slot)
		policyHandle := tpm2.TPMHandle(0x03000000 + slot)
		if st.entries[hmacHandle] != nil || st.entries[policyHandle] != nil ||
			saved.reserved(hmacHandle) || saved.reserved(policyHandle) {
			continue
		}
		if typ == tpm2.TPMSEHMAC {
			return hmacHandle, true
		}
		return policyHandle, true
	}
	return 0, false
}

// install publishes an already prepared session at h.
func (st *sessionSlots) install(h tpm2.TPMHandle, sess *session) {
	if st.entries == nil {
		st.entries = make(map[tpm2.TPMHandle]*session)
	}
	st.entries[h] = sess
}

// remove returns the session with its observation lifetime intact, or nil for
// an empty slot.
func (st *sessionSlots) remove(h tpm2.TPMHandle) *session {
	sess := st.entries[h]
	delete(st.entries, h)
	return sess
}

// all yields live sessions in unspecified order. Hold the device lock
// throughout iteration.
func (st *sessionSlots) all() iter.Seq[*session] { return maps.Values(st.entries) }
