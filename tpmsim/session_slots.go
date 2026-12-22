package tpmsim

import (
	"iter"
	"maps"

	"github.com/google/go-tpm/tpm2"
)

// policySessionHandleLimit is the reference's MAX_ACTIVE_SESSIONS: the width
// of the policy session handle range, independent of how many sessions may be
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

// lookup returns the loaded session at h, or nil when the slot is empty.
func (st *sessionSlots) lookup(h tpm2.TPMHandle) *session {
	return st.entries[h]
}

func (st *sessionSlots) count() int { return len(st.entries) }

// inRange reports whether h names one of this TPM's session slots.
func (st *sessionSlots) inRange(h tpm2.TPMHandle) bool {
	return (h>>24 == 0x02 || h>>24 == 0x03) && h&0xffffff < policySessionHandleLimit
}

// allocate returns the lowest free handle in the requested session namespace.
// A slot is free only when neither session handle is loaded or reserved. It
// does not publish the session; the caller installs it after preparation.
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

// remove deletes h and returns the removed session, preserving its old
// observation lifetime for the caller to report.
func (st *sessionSlots) remove(h tpm2.TPMHandle) *session {
	sess := st.entries[h]
	delete(st.entries, h)
	return sess
}

// all visits loaded sessions under the device lock without allocating an
// intermediate slice.
func (st *sessionSlots) all() iter.Seq[*session] { return maps.Values(st.entries) }
