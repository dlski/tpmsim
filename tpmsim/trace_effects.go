package tpmsim

import (
	"github.com/google/go-tpm/tpm2"
)

func (o *observationState) traceSeq(seq uint64) {
	if rec := o.active; rec != nil {
		rec.seq = seq
	}
}

func (s *TPM) traceHandles(handles []tpm2.TPMHandle) {
	rec := s.obs.active
	if rec == nil {
		return
	}
	for _, h := range handles {
		var lifetime uint64
		if obj := s.lookupObject(h); obj != nil {
			lifetime = obj.Lifetime
		} else if sess := s.startup.sessions.lookup(h); sess != nil {
			lifetime = sess.Lifetime
		}
		rec.addHandle(uint32(h), lifetime)
		if h>>24 == 0x02 || h>>24 == 0x03 {
			rec.addSessionRef(uint32(h), lifetime)
		}
	}
}

func (s *TPM) traceAuthSessions(sessions []authSession) {
	rec := s.obs.active
	if rec == nil {
		return
	}
	for _, a := range sessions {
		var lifetime uint64
		if sess := s.startup.sessions.lookup(a.handle); sess != nil {
			lifetime = sess.Lifetime
		}
		rec.addSessionRef(uint32(a.handle), lifetime)
	}
}

func traceFaultLabel(f *activeFault) string {
	if f.answer {
		if rc, ok := parseResponseCodeKind(f.kind); ok {
			return ResponseCodeKind(rc)
		}
	}
	return f.kind
}

func (o *observationState) traceFault(f *activeFault) {
	rec := o.active
	if rec == nil {
		return
	}
	rec.addFault(traceFaultLabel(f))
}

func (o *observationState) traceAllocatedObject(obj *object) {
	rec := o.active
	if rec == nil {
		return
	}
	e := traceEffect{
		kind: traceEffectAllocated, handle: uint32(obj.Handle),
		lifetime: obj.Lifetime, parentLifetime: obj.ParentLifetime,
	}
	n, trunc := setTraceBytes(e.name[:], obj.Name)
	e.nameLen, e.hasName = n, true
	if trunc {
		rec.truncated = true
	}
	rec.addEffect(e)
}

func (o *observationState) traceCreatedObject(pub *tpm2.TPMTPublic, parentLifetime uint64) {
	rec := o.active
	if rec == nil {
		return
	}
	name, err := objectName(pub)
	if err != nil {
		return
	}
	o.traceChildName(name, parentLifetime)
}

func (o *observationState) traceChildName(name []byte, parentLifetime uint64) {
	rec := o.active
	if rec == nil {
		return
	}
	e := traceEffect{kind: traceEffectCreated, parentLifetime: parentLifetime}
	n, trunc := setTraceBytes(e.name[:], name)
	e.nameLen, e.hasName = n, true
	if trunc {
		rec.truncated = true
	}
	rec.addEffect(e)
}

func (o *observationState) traceAllocatedSession(sess *session) {
	rec := o.active
	if rec == nil {
		return
	}
	rec.addEffect(traceEffect{
		kind: traceEffectAllocated, handle: uint32(sess.Handle), lifetime: sess.Lifetime,
	})
}

func (o *observationState) traceFlushedObject(obj *object) {
	rec := o.active
	if rec == nil {
		return
	}
	e := traceEffect{
		kind: traceEffectFlushed, handle: uint32(obj.Handle), lifetime: obj.Lifetime,
	}
	n, trunc := setTraceBytes(e.name[:], obj.Name)
	e.nameLen, e.hasName = n, true
	if trunc {
		rec.truncated = true
	}
	rec.addEffect(e)
}

func (o *observationState) traceFlushedSession(sess *session) {
	rec := o.active
	if rec == nil {
		return
	}
	rec.addEffect(traceEffect{
		kind: traceEffectFlushed, handle: uint32(sess.Handle), lifetime: sess.Lifetime,
	})
}

func (o *observationState) tracePolicyDigest(sess *session) {
	rec := o.active
	if rec == nil {
		return
	}
	e := traceEffect{
		kind: traceEffectPolicyDigest, handle: uint32(sess.Handle), lifetime: sess.Lifetime,
	}
	n, trunc := setTraceBytes(e.digest[:], sess.Digest)
	e.digestLen, e.hasDigest = n, true
	if trunc {
		rec.truncated = true
	}
	rec.addEffect(e)
}

func (o *observationState) traceContinued(sess *session) {
	rec := o.active
	if rec == nil {
		return
	}
	rec.addEffect(traceEffect{
		kind: traceEffectContinued, handle: uint32(sess.Handle), lifetime: sess.Lifetime,
	})
}

func (o *observationState) traceConsumed(sess *session) {
	rec := o.active
	if rec == nil {
		return
	}
	rec.addEffect(traceEffect{
		kind: traceEffectConsumed, handle: uint32(sess.Handle), lifetime: sess.Lifetime,
	})
}

func (o *observationState) tracePCRExtend(bank tpm2.TPMAlgID, idx int, value []byte) {
	rec := o.active
	if rec == nil {
		return
	}
	e := traceEffect{
		kind: traceEffectPCR, bank: uint16(bank), pcrIndex: uint8(idx),
	}
	n, trunc := setTraceBytes(e.digest[:], value)
	e.digestLen, e.hasDigest = n, true
	if trunc {
		rec.truncated = true
	}
	rec.addEffect(e)
}

// traceContext links a saved handle to its previous installation. The
// allocation effect on load records the new installation separately.
func (o *observationState) traceContext(kind uint8, h tpm2.TPMHandle, lifetime uint64) {
	if rec := o.active; rec != nil {
		if h>>24 == 2 || h>>24 == 3 {
			rec.addSessionRef(uint32(h), lifetime)
		}
		rec.addEffect(traceEffect{kind: kind, handle: uint32(h), lifetime: lifetime})
	}
}

func (o *observationState) traceNVLock(kind uint8, n *nvArea) {
	if rec := o.active; rec != nil {
		rec.addEffect(traceEffect{kind: kind, nvIndex: uint32(n.Index)})
	}
}

func (o *observationState) traceNVDefined(n *nvArea) {
	rec := o.active
	if rec == nil {
		return
	}
	e := traceEffect{
		kind: traceEffectNVDefined, nvIndex: uint32(n.Index),
		nvSize: n.Public.DataSize,
	}
	name := nvName(n)
	ln, trunc := setTraceBytes(e.name[:], name)
	e.nameLen, e.hasName = ln, true
	if trunc {
		rec.truncated = true
	}
	rec.addEffect(e)
}

func (o *observationState) traceNVUndefined(n *nvArea) {
	rec := o.active
	if rec == nil {
		return
	}
	e := traceEffect{kind: traceEffectNVUndefined, nvIndex: uint32(n.Index)}
	name := nvName(n)
	ln, trunc := setTraceBytes(e.name[:], name)
	e.nameLen, e.hasName = ln, true
	if trunc {
		rec.truncated = true
	}
	rec.addEffect(e)
}

func (o *observationState) traceNVWritten(index tpm2.TPMHandle, offset, length int) {
	rec := o.active
	if rec == nil {
		return
	}
	rec.addEffect(traceEffect{
		kind: traceEffectNVWritten, nvIndex: uint32(index),
		nvOffset: uint32(offset), nvLength: uint32(length),
	})
}

func (o *observationState) traceShutdown(kind shutdownKind) {
	rec := o.active
	if rec == nil {
		return
	}
	switch kind {
	case shutdownClear:
		rec.addEffect(traceEffect{kind: traceEffectShutdownClear})
	case shutdownState:
		rec.addEffect(traceEffect{kind: traceEffectShutdownState})
	}
}
