package tpmsim

import "github.com/dlski/tpmsim/tpmsim/inspect"

// projectPage requires detached records and can run outside the device lock.
func projectPage(page inspect.Page, recs []traceRecord) inspect.Page {
	if !page.Enabled {
		return page
	}
	page.Records = make([]inspect.Record, len(recs))
	for i := range recs {
		page.Records[i] = convertTraceRecord(&recs[i])
	}
	return page
}

func traceEffectKind(kind uint8) string {
	switch kind {
	case traceEffectAllocated:
		return inspect.EffectAllocated
	case traceEffectCreated:
		return inspect.EffectCreated
	case traceEffectFlushed:
		return inspect.EffectFlushed
	case traceEffectConsumed:
		return inspect.EffectConsumed
	case traceEffectContinued:
		return inspect.EffectContinued
	case traceEffectPolicyDigest:
		return inspect.EffectPolicyDigest
	case traceEffectPCR:
		return inspect.EffectPCR
	case traceEffectNVDefined:
		return inspect.EffectNVDefined
	case traceEffectNVUndefined:
		return inspect.EffectNVUndefined
	case traceEffectNVWritten:
		return inspect.EffectNVWritten
	case traceEffectContextSaved:
		return inspect.EffectContextSaved
	case traceEffectContextRestored:
		return inspect.EffectContextRestored
	case traceEffectContextReleased:
		return inspect.EffectContextReleased
	case traceEffectNVReadLocked:
		return inspect.EffectNVReadLocked
	case traceEffectNVWriteLocked:
		return inspect.EffectNVWriteLocked
	case traceEffectShutdownClear:
		return inspect.EffectShutdownClear
	case traceEffectShutdownState:
		return inspect.EffectShutdownState
	}
	return ""
}

func convertTraceRecord(rec *traceRecord) inspect.Record {
	out := inspect.Record{
		Cursor:          rec.cursor,
		Command:         rec.command,
		CommandName:     rec.commandName,
		Seq:             rec.seq,
		RequestLen:      rec.requestLen,
		ResponseLen:     rec.responseLen,
		RC:              rec.rc,
		ClockMS:         rec.clockMS,
		HostTiming:      rec.hostTiming,
		HostStartNS:     rec.hostStartNS,
		HostDurationNS:  rec.hostDurationNS,
		Truncated:       rec.truncated,
		Handles:         make([]uint32, rec.handleCount),
		HandleLifetimes: make([]uint64, rec.handleCount),
		Sessions:        make([]inspect.SessionRef, int(rec.sessionCount)),
		Faults:          make([]string, int(rec.faultCount)),
		Effects:         make([]inspect.Effect, int(rec.effectCount)),
	}
	if rec.kind == traceKindLifecycle {
		out.Kind = inspect.RecordLifecycle
		out.Lifecycle = rec.commandName
	} else {
		out.Kind = inspect.RecordCommand
	}
	for i := range out.Handles {
		out.Handles[i] = rec.handles[i]
		out.HandleLifetimes[i] = rec.handleLifetimes[i]
	}
	for i := range out.Sessions {
		out.Sessions[i] = inspect.SessionRef{
			Handle:   rec.sessions[i].handle,
			Lifetime: rec.sessions[i].lifetime,
		}
	}
	for i := range out.Faults {
		out.Faults[i] = rec.faults[i]
	}
	for i := range out.Effects {
		e := &rec.effects[i]
		oe := inspect.Effect{
			Kind:           traceEffectKind(e.kind),
			Handle:         e.handle,
			Lifetime:       e.lifetime,
			ParentLifetime: e.parentLifetime,
			Bank:           e.bank,
			PCRIndex:       int(e.pcrIndex),
			NVIndex:        e.nvIndex,
			NVOffset:       e.nvOffset,
			NVLength:       e.nvLength,
			NVSize:         e.nvSize,
		}
		if e.hasName {
			oe.Name = append([]byte(nil), e.name[:e.nameLen]...)
		}
		if e.hasDigest {
			oe.Digest = append([]byte(nil), e.digest[:e.digestLen]...)
		}
		out.Effects[i] = oe
	}
	return out
}
