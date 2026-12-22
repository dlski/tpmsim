package tpmaudit

import (
	"fmt"

	"net/url"

	"strconv"
	"strings"

	"example.org/tpmsim/inspect"
)

func parseFilters(q url.Values) (filterSpec, []string) {
	f := filterSpec{}
	raw := func(key string) string {
		return clip(strings.TrimSpace(firstQuery(q, key)), maxFilterTextBytes)
	}
	f.form.Op = raw("op")
	f.form.Handle = raw("handle")
	f.form.Session = raw("session")
	f.form.SessionLifetime = raw("session_lifetime")
	resultRaw := strings.ToLower(raw("result"))
	switch resultRaw {
	case "success", "ok":
		f.result = "success"
		f.form.Result = "success"
	case "error", "fail", "failure":
		f.result = "error"
		f.form.Result = "error"
	case "":
	default:
		// Ignore unrecognized values with a safe notice.
		f.form.Result = ""
	}
	var notices []string
	if f.form.Op != "" {
		f.op = strings.ToLower(f.form.Op)
	}
	if f.form.Handle != "" {
		v, ok := parseHandleFilter(f.form.Handle)
		if ok {
			f.handle = v
			f.handleSet = true
		} else {
			notices = append(notices, "Handle filter must be a hexadecimal or decimal number and was ignored.")
		}
	}
	if f.form.Session != "" {
		v, ok := parseHandleFilter(f.form.Session)
		if ok {
			f.session = v
			f.sessionSet = true
		} else {
			notices = append(notices, "Session filter must be a hexadecimal or decimal number and was ignored.")
		}
	}
	if f.form.SessionLifetime != "" {
		v, ok := parseUintString(f.form.SessionLifetime, 64)
		if ok {
			f.sessionLifetime = v
			f.sessionLifetimeSet = true
		} else {
			notices = append(notices, "Session lifetime filter must be a non-negative number and was ignored.")
		}
	}
	if resultRaw != "" && f.result == "" {
		notices = append(notices, "Result filter must be success or error and was ignored.")
	}
	f.active = f.op != "" || f.handleSet || f.sessionSet || f.sessionLifetimeSet || f.result != ""
	return f, notices
}

func parseHandleFilter(s string) (uint32, bool) {
	s = strings.TrimSpace(s)
	trimmed := strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	if !strings.HasPrefix(strings.ToLower(s), "0x") && len(trimmed) == 8 {
		if v, err := strconv.ParseUint(trimmed, 16, 32); err == nil {
			return uint32(v), true
		}
	}
	v, ok := parseUintString(s, 32)
	return uint32(v), ok
}

func parseUintQuery(s string, bits int) (uint64, bool) {
	if strings.TrimSpace(s) == "" {
		return 0, false
	}
	return parseUintString(s, bits)
}

func parseUintString(s string, bits int) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	base := 10
	if strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X") {
		base = 16
		s = s[2:]
	}
	if s == "" {
		return 0, false
	}
	if v, err := strconv.ParseUint(s, base, bits); err == nil {
		return v, true
	}
	if base == 10 {
		if v, err := strconv.ParseUint(s, 16, bits); err == nil {
			return v, true
		}
	}
	return 0, false
}

func parseLimit(s string) int {
	v, ok := parseUintQuery(s, 32)
	if !ok || v == 0 {
		return defaultCmdLimit
	}
	if v > maxCommandLimit {
		return maxCommandLimit
	}
	return int(v)
}

func fillCommands(cv *commandsView, page inspect.Page, cursor uint64, limit int, filter filterSpec) {
	cv.Cursor = cursor
	cv.Limit = limit
	cv.Expired = page.Expired
	cv.Missed = page.Missed
	cv.Oldest = page.OldestCursor
	cv.Latest = page.LatestCursor
	cv.Total = len(page.Records)
	cv.ClearLink = "/commands"
	for _, rec := range page.Records {
		row := buildCommandRow(rec)
		if !matchesFilter(rec, filter) {
			continue
		}
		cv.Records = append(cv.Records, row)
	}
	cv.Shown = len(cv.Records)
	if len(cv.Records) == 0 {
		switch {
		case filter.active:
			cv.EmptyTitle = "No records match these filters"
			cv.EmptyText = "Clear one or more filters to see more retained commands."
		case cursor > 0:
			cv.EmptyTitle = "No records after this cursor"
			cv.EmptyText = "The cursor is at or beyond the latest observed record, or the ring has wrapped."
		default:
			cv.EmptyTitle = "No commands observed yet"
			cv.EmptyText = "Dispatched commands and host lifecycle events will appear here in cursor order."
		}
	}
	if len(page.Records) > 0 {
		last := page.Records[len(page.Records)-1]
		if len(page.Records) == limit && page.LatestCursor > last.Cursor {
			cv.HasMore = true
			q := url.Values{}
			q.Set("cursor", strconv.FormatUint(last.Cursor, 10))
			q.Set("limit", strconv.Itoa(limit))
			if filter.form.Op != "" {
				q.Set("op", filter.form.Op)
			}
			if filter.form.Handle != "" {
				q.Set("handle", filter.form.Handle)
			}
			if filter.form.Session != "" {
				q.Set("session", filter.form.Session)
			}
			if filter.form.SessionLifetime != "" {
				q.Set("session_lifetime", filter.form.SessionLifetime)
			}
			if filter.form.Result != "" {
				q.Set("result", filter.form.Result)
			}
			cv.NextLink = "/commands?" + q.Encode()
		}
	}
}

func matchesFilter(rec inspect.Record, f filterSpec) bool {
	if f.op != "" && !strings.Contains(strings.ToLower(recordOperation(rec)), f.op) {
		return false
	}
	if f.handleSet {
		matched := false
		for _, h := range rec.Handles {
			if h == f.handle {
				matched = true
				break
			}
		}
		if !matched {
			for _, e := range rec.Effects {
				if e.Handle == f.handle || (e.NVIndex != 0 && e.NVIndex == f.handle) {
					matched = true
					break
				}
			}
		}
		if !matched {
			return false
		}
	}
	if f.sessionSet || f.sessionLifetimeSet {
		matched := false
		for _, s := range rec.Sessions {
			if f.sessionSet && s.Handle != f.session {
				continue
			}
			if f.sessionLifetimeSet && s.Lifetime != f.sessionLifetime {
				continue
			}
			matched = true
			break
		}
		if !matched {
			// A lifetime-only filter still requires an explicit session ref.
			return false
		}
	}
	switch f.result {
	case "success":
		if rec.Kind == inspect.RecordLifecycle || rec.RC != 0 {
			return false
		}
	case "error":
		if rec.Kind == inspect.RecordLifecycle || rec.RC == 0 {
			return false
		}
	}
	return true
}

func buildCommandRow(rec inspect.Record) commandRow {
	row := commandRow{
		Cursor:    rec.Cursor,
		Link:      fmt.Sprintf("/commands/%d", rec.Cursor),
		Lifecycle: rec.Kind == inspect.RecordLifecycle,
		Operation: recordOperation(rec),
		Clock:     formatClock(rec.ClockMS),
		RC:        formatRC(rec.RC),
		RCLabel:   rcLabel(rec.RC),
		HasRC:     rec.Kind != inspect.RecordLifecycle,
		OK:        rec.Kind != inspect.RecordLifecycle && rec.RC == 0,
		Truncated: rec.Truncated,
	}
	if rec.Command != 0 {
		row.Code = fmt.Sprintf("0x%08X", rec.Command)
	} else {
		row.Code = "—"
	}
	if rec.Seq > 0 {
		row.Seq = strconv.FormatUint(rec.Seq, 10)
	} else {
		row.Seq = "—"
	}
	for _, h := range rec.Handles {
		row.Handles = append(row.Handles, formatHandle(h))
	}
	for _, s := range rec.Sessions {
		row.Sessions = append(row.Sessions, sessionRefView{
			Handle:       formatHandle(s.Handle),
			Lifetime:     formatLifetime(s.Lifetime),
			LifetimeNote: lifetimeNote(s.Lifetime),
			Link:         commandsSessionLink(s.Handle, s.Lifetime, true),
		})
	}
	row.Faults = append(row.Faults, rec.Faults...)
	for _, e := range rec.Effects {
		row.Effects = append(row.Effects, makeEffectView(e))
	}
	return row
}

func buildDetail(rec inspect.Record) *detailView {
	d := &detailView{BackLink: "/commands"}
	r := detailRecord{
		Cursor:      rec.Cursor,
		KindLabel:   "Wire command",
		Operation:   recordOperation(rec),
		Clock:       formatClock(rec.ClockMS),
		RequestLen:  rec.RequestLen,
		ResponseLen: rec.ResponseLen,
		RC:          formatRC(rec.RC),
		RCLabel:     rcLabel(rec.RC),
		HasRC:       rec.Kind != inspect.RecordLifecycle,
		OK:          rec.Kind != inspect.RecordLifecycle && rec.RC == 0,
		Truncated:   rec.Truncated,
	}
	if rec.Kind == inspect.RecordLifecycle {
		r.KindLabel = "Host lifecycle event"
		r.RC = "—"
		r.RCLabel = "—"
	}
	if rec.Command != 0 {
		r.Code = fmt.Sprintf("0x%08X", rec.Command)
		r.HasCode = true
	} else {
		r.Code = "—"
	}
	if rec.Seq > 0 {
		r.Seq = strconv.FormatUint(rec.Seq, 10)
	} else {
		r.Seq = "—"
	}
	r.Faults = append(r.Faults, rec.Faults...)
	for i, h := range rec.Handles {
		note := "No device lifetime for this handle."
		if i < len(rec.HandleLifetimes) && rec.HandleLifetimes[i] != 0 {
			note = "Lifetime " + formatLifetime(rec.HandleLifetimes[i]) + " at command entry."
		}
		var refs []string
		for _, s := range rec.Sessions {
			if s.Handle != h {
				continue
			}
			if s.Lifetime == 0 {
				refs = append(refs, "session reference with no instance lifetime")
			} else {
				refs = append(refs, "session lifetime "+formatLifetime(s.Lifetime))
			}
		}
		if len(refs) > 0 {
			note = "Referenced as " + strings.Join(refs, ", ") + "."
		}
		r.Handles = append(r.Handles, handleDetail{Handle: formatHandle(h), Note: note})
	}
	for _, s := range rec.Sessions {
		r.Sessions = append(r.Sessions, sessionRefView{
			Handle:       formatHandle(s.Handle),
			Lifetime:     formatLifetime(s.Lifetime),
			LifetimeNote: lifetimeNote(s.Lifetime),
			Link:         commandsSessionLink(s.Handle, s.Lifetime, true),
		})
	}
	for _, e := range rec.Effects {
		r.Effects = append(r.Effects, makeEffectView(e))
	}
	d.Record = r
	return d
}

func makeEffectView(e inspect.Effect) effectView {
	label := effectLabel(e.Kind)
	ev := effectView{
		KindKey:  e.Kind,
		Label:    label,
		Handle:   formatHandleOr(e.Handle, ""),
		Lifetime: formatLifetimeOrEmpty(e.Lifetime),
		Parent:   formatLifetimeOrEmpty(e.ParentLifetime),
		Name:     formatHexOr(e.Name, ""),
		Digest:   formatHexOr(e.Digest, ""),
	}
	if e.Kind == inspect.EffectPCR || e.Bank != 0 {
		ev.Bank = algLabel(e.Bank)
		ev.PCR = strconv.Itoa(int(e.PCRIndex))
	}
	if e.NVIndex != 0 || strings.HasPrefix(e.Kind, "nv_") {
		ev.NVIndex = formatIndex(e.NVIndex)
		switch e.Kind {
		case inspect.EffectNVDefined:
			ev.NVDetail = fmt.Sprintf("size %d bytes", e.NVSize)
		case inspect.EffectNVWritten:
			ev.NVDetail = fmt.Sprintf("offset %d · length %d", e.NVOffset, e.NVLength)
		}
	}
	switch e.Kind {
	case inspect.EffectPCR:
		ev.Link = fmt.Sprintf("/registers#pcr-%04x-%d", e.Bank, e.PCRIndex)
		ev.LinkText = "Registers"
	case inspect.EffectNVReadLocked, inspect.EffectNVWriteLocked, inspect.EffectNVDefined, inspect.EffectNVUndefined, inspect.EffectNVWritten:
		ev.Link = fmt.Sprintf("/registers#nv-%08x", e.NVIndex)
		ev.LinkText = "Registers"
	case inspect.EffectPolicyDigest, inspect.EffectContinued, inspect.EffectConsumed:
		ev.Link = "/sessions"
		ev.LinkText = "Sessions"
	case inspect.EffectContextSaved, inspect.EffectContextRestored, inspect.EffectContextReleased, inspect.EffectAllocated, inspect.EffectFlushed:
		if e.Handle>>24 == 0x02 || e.Handle>>24 == 0x03 {
			ev.Link = "/sessions"
			ev.LinkText = "Sessions"
		} else {
			ev.Link = "/keys"
			ev.LinkText = "Keys"
		}
	case inspect.EffectCreated:
		ev.Link = "/keys"
		ev.LinkText = "Keys"
	case inspect.EffectShutdownClear, inspect.EffectShutdownState:
		ev.Link = "/"
		ev.LinkText = "Overview"
	}
	var parts []string
	if ev.Handle != "" {
		parts = append(parts, "handle "+ev.Handle)
	}
	if ev.Lifetime != "" {
		parts = append(parts, "lifetime "+ev.Lifetime)
	}
	if ev.Parent != "" {
		parts = append(parts, "parent "+ev.Parent)
	}
	if ev.Name != "" {
		parts = append(parts, "name "+shortHexBytes(e.Name))
	}
	if ev.Digest != "" {
		parts = append(parts, "digest "+shortHexBytes(e.Digest))
	}
	if ev.Bank != "" {
		parts = append(parts, "bank "+ev.Bank+" · PCR "+ev.PCR)
	}
	if ev.NVIndex != "" {
		parts = append(parts, "NV "+ev.NVIndex)
	}
	if ev.NVDetail != "" {
		parts = append(parts, ev.NVDetail)
	}
	ev.Summary = ev.Label
	if len(parts) > 0 {
		ev.Summary += " · " + strings.Join(parts, " · ")
	}
	return ev
}

func recordOperation(rec inspect.Record) string {
	if rec.Kind == inspect.RecordLifecycle {
		switch rec.Lifecycle {
		case inspect.LifecycleReset:
			return "Host reset"
		case inspect.LifecycleRestart:
			return "Host restart"
		case inspect.LifecycleClose:
			return "Host close"
		default:
			if rec.Lifecycle != "" {
				return rec.Lifecycle
			}
			return "Lifecycle event"
		}
	}
	if rec.CommandName != "" {
		if strings.HasPrefix(rec.CommandName, "TPM_CC_0x") {
			if name := commandNames[rec.Command]; name != "" {
				return name
			}
		}
		return rec.CommandName
	}
	if name := commandNames[rec.Command]; name != "" {
		return name
	}
	if rec.Command != 0 {
		return fmt.Sprintf("TPM_CC_0x%08X", rec.Command)
	}
	return "Command"
}

func effectLabel(kind string) string {
	switch kind {
	case inspect.EffectAllocated:
		return "Allocated"
	case inspect.EffectCreated:
		return "Created (not loaded)"
	case inspect.EffectFlushed:
		return "Flushed"
	case inspect.EffectConsumed:
		return "Policy consumed"
	case inspect.EffectContinued:
		return "Session continued (nonce rotated)"
	case inspect.EffectPolicyDigest:
		return "Policy digest updated"
	case inspect.EffectPCR:
		return "PCR extended"
	case inspect.EffectNVDefined:
		return "NV defined"
	case inspect.EffectNVUndefined:
		return "NV undefined"
	case inspect.EffectNVWritten:
		return "NV written"
	case inspect.EffectContextSaved:
		return "Context saved"
	case inspect.EffectContextRestored:
		return "Session restored"
	case inspect.EffectContextReleased:
		return "Saved slot released"
	case inspect.EffectNVReadLocked:
		return "NV read locked"
	case inspect.EffectNVWriteLocked:
		return "NV write locked"
	case inspect.EffectShutdownClear:
		return "Shutdown (clear)"
	case inspect.EffectShutdownState:
		return "Shutdown (state)"
	case "":
		return "Effect"
	default:
		return kind
	}
}

func ekTargetID(alg inspect.EKAlg) string { return "ek-" + strconv.Itoa(int(alg)) }
func nvTargetID(index uint32) string      { return fmt.Sprintf("nv-%08x", index) }
func objectTargetID(lifetime uint64, handle uint32) string {
	if lifetime > 0 {
		return "object-" + strconv.FormatUint(lifetime, 10)
	}
	return fmt.Sprintf("object-h-%08x", handle)
}

func sessionsObjectLink(id string) string {
	q := url.Values{}
	q.Set("object", id)
	return "/sessions?" + q.Encode()
}

func commandsSessionLink(handle uint32, lifetime uint64, withLifetime bool) string {
	q := url.Values{}
	q.Set("session", formatHandle(handle))
	if withLifetime {
		q.Set("session_lifetime", strconv.FormatUint(lifetime, 10))
	}
	return "/commands?" + q.Encode()
}
