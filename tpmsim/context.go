package tpmsim

import (
	"bytes"
	"encoding/gob"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// Object saves are reusable. A session save reserves the original handle
// until load, flush or reset, but frees a loaded-session slot immediately.
type contextState struct {
	// A fresh epoch on reset keeps even repeatable test seeds from reviving old blobs.
	epoch                 [32]byte
	objectSeq, sessionSeq uint64
	clearThrough          uint64 // stClear saves through this sequence expired at restart
	saved                 savedSessions
}

// A reservation survives until ContextLoad, FlushContext or reset.
// lifetime is a trace join only and is never placed in the context blob.
type savedSession struct{ sequence, lifetime uint64 }

type savedSessions map[tpm2.TPMHandle]savedSession

const contextGapMax = 255

// reserved reports whether h has a live saved-session reservation. A
// reservation keeps its slot across both session namespaces until load, flush
// or reset.
func (saved savedSessions) reserved(h tpm2.TPMHandle) bool {
	return saved[h].sequence != 0
}

// Session timing is part of the authorization decision. Keep both timestamps
// in the protected payload even though they are private fields on session.
type sessionImage struct {
	Policy            session
	Started, Deadline uint64
}

// cmdContextSave implements TPM2_ContextSave (Part 3 §28.2).
// An object stays loaded. A session gives up its loaded slot only after wrapping succeeds.
func cmdContextSave(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	if err := c.endParameters(); err != nil {
		return nil, nil, err
	}
	h := c.handles[0]
	st := &s.startup.contexts
	if o := s.startup.objects.lookup(h); o != nil {
		marker, payload, err := saveTransient(o)
		if err != nil {
			return nil, nil, wire.Errorf(tpm2.TPMRCFailure, "tpmsim: saving object: %v", err)
		}
		blob, err := s.wrapContext(st.objectSeq+1, marker, o.Hierarchy, payload)
		if err != nil {
			return nil, nil, err
		}
		st.objectSeq++
		s.obs.traceContext(traceEffectContextSaved, h, o.Lifetime)
		return nil, blob, nil
	}
	ps := s.startup.sessions.lookup(h)
	if ps == nil {
		return nil, nil, wire.HandleError(tpm2.TPMRCHandle, 1)
	}
	for _, saved := range st.saved {
		if st.sessionSeq+1-saved.sequence > contextGapMax {
			return nil, nil, wire.Errorf(tpm2.TPMRCContextGap, "tpmsim: restore or flush the oldest saved session first")
		}
	}
	img := sessionImage{Policy: *ps, Started: ps.startedMS, Deadline: ps.deadlineMS}
	img.Policy.Lifetime = 0
	blob, err := s.wrapContext(st.sessionSeq+1, h, tpm2.TPMRHNull, img)
	if err != nil {
		return nil, nil, err
	}
	st.sessionSeq++
	st.saved[h] = savedSession{sequence: st.sessionSeq, lifetime: ps.Lifetime}
	s.obs.traceContext(traceEffectContextSaved, h, ps.Lifetime)
	s.startup.sessions.remove(h)
	return nil, blob, nil
}

// cmdContextLoad implements TPM2_ContextLoad (Part 3 §28.3).
// Authenticate the saved identity before consuming any session reservation.
func cmdContextLoad(s *TPM, c *cmdCtx) ([]byte, []byte, error) {
	ctx, err := tpm2.Unmarshal[tpm2.TPMSContext](c.params)
	if err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCInsufficient, 1)
	}
	if len(tpm2.Marshal(*ctx)) != len(c.params) {
		return nil, nil, wire.Errorf(tpm2.TPMRCSize, "tpmsim: trailing ContextLoad parameters")
	}
	plain, err := s.unwrapContext(ctx)
	if err != nil {
		return nil, nil, err
	}
	dec := gob.NewDecoder(bytes.NewReader(plain))
	switch ctx.SavedHandle {
	case tpm2.TPMIDHSavedTransient, tpm2.TPMIDHSavedTransientClear, tpm2.TPMIDHSavedSequence:
		// The authenticated marker also covers an inherited stClear attribute.
		if ctx.SavedHandle == tpm2.TPMIDHSavedTransientClear && ctx.Sequence <= s.startup.contexts.clearThrough {
			return nil, nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
		}
		if !s.startup.hier.enabled(ctx.Hierarchy) {
			return nil, nil, wire.Errorf(tpm2.TPMRCHierarchy, "tpmsim: saved hierarchy is disabled")
		}
		return s.restoreContextObject(ctx, dec)
	}
	return s.restoreContextSession(ctx, dec)
}

func (s *TPM) restoreContextObject(ctx *tpm2.TPMSContext, dec *gob.Decoder) ([]byte, []byte, error) {
	h, ok := s.startup.objects.allocate(s.cfg.maxObjects)
	if !ok {
		return nil, nil, wire.Errorf(tpm2.TPMRCObjectMemory, "tpmsim: no free transient slot")
	}
	o, err := loadTransient(ctx, dec)
	if err != nil || !s.profile.families.allowsPublic(o.Area) {
		return nil, nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	s.installTransient(h, o)
	return handleName(h), nil, nil
}

func (s *TPM) restoreContextSession(ctx *tpm2.TPMSContext, dec *gob.Decoder) ([]byte, []byte, error) {
	h := ctx.SavedHandle
	saved, ok := s.startup.contexts.saved[h]
	if !ok || saved.sequence != ctx.Sequence {
		return nil, nil, wire.ParamError(tpm2.TPMRCHandle, 1)
	}
	if s.startup.sessions.count() >= s.cfg.maxSessions {
		return nil, nil, wire.Errorf(tpm2.TPMRCSessionMemory, "tpmsim: no free session slot")
	}
	var img sessionImage
	if err := dec.Decode(&img); err != nil {
		return nil, nil, wire.ParamError(tpm2.TPMRCIntegrity, 1)
	}
	ps := &img.Policy
	ps.startedMS, ps.deadlineMS = img.Started, img.Deadline
	ps.Lifetime = s.obs.assignLifetime()
	s.startup.sessions.install(h, ps)
	s.obs.traceContext(traceEffectContextRestored, h, saved.lifetime)
	delete(s.startup.contexts.saved, h)
	s.obs.traceAllocatedSession(ps)
	return handleName(h), nil, nil
}
