package tpmaudit

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"example.org/tpmsim/inspect"
)

// supervisorView joins one public snapshot to a bounded trace. The simulator
// owns all state. No history or object references survive this HTTP request.
type supervisorView struct {
	Cursor                     uint64
	PCRGeneration              uint32
	Keys, Live, Saved, Indices int
	Items                      []entity
	Focus                      *entity
	Events                     []supervisorEvent
	Window, Warning            string
	Refusals                   int
}

type entity struct {
	Title, Address, Summary, Explanation, Link string
	Selected                                   bool
	lifetime                                   uint64
	nv                                         uint32
}

type supervisorEvent struct {
	Cursor                                   uint64
	Operation, Result, Link, Changes, Reason string
	Failed, Truncated                        bool
}

// A lifetime names one installation in one open device. A saved session
// keeps its former lifetime until reload. An NV index is only an address.
func (e entity) touchedBy(r inspect.Record) bool {
	if e.nv != 0 {
		if slices.Contains(r.Handles, e.nv) {
			return true
		}
		for _, change := range r.Effects {
			if change.NVIndex == e.nv {
				return true
			}
		}
		return false
	}
	if e.lifetime == 0 {
		return false
	}
	if slices.Contains(r.HandleLifetimes, e.lifetime) {
		return true
	}
	for _, session := range r.Sessions {
		if session.Lifetime == e.lifetime {
			return true
		}
	}
	for _, change := range r.Effects {
		if change.Lifetime == e.lifetime || change.ParentLifetime == e.lifetime {
			return true
		}
	}
	return false
}

func (h *auditHandler) staleFocus(w http.ResponseWriter, r *http.Request) {
	h.notice(w, r, http.StatusConflict, "supervisor", "Supervisor", "Observation changed",
		"The device changed or this selection is no longer present. Open Supervisor to choose from the current inventory.")
}

func (h *auditHandler) supervisor(w http.ResponseWriter, r *http.Request, q url.Values) {
	snap, page, state, ok := h.loadPreview(w, r, "supervisor", "Supervisor")
	if !ok {
		return
	}
	stream := snap.Observation.Stream
	if (q.Has("focus") || q.Has("stream")) && (stream == "" || q.Get("stream") != stream) {
		h.staleFocus(w, r)
		return
	}
	sv := inventory(snap)
	for i := range sv.Items {
		item := &sv.Items[i]
		key := fmt.Sprintf("life-%d", item.lifetime)
		if item.nv != 0 {
			key = nvTargetID(item.nv)
		} else if item.lifetime == 0 {
			continue
		}
		if stream == "" {
			continue
		}
		item.Link = "/supervisor?stream=" + url.QueryEscape(stream) + "&focus=" + key
		if key == q.Get("focus") {
			item.Selected = true
			sv.Focus = item
		}
	}
	if q.Has("focus") && sv.Focus == nil {
		h.staleFocus(w, r)
		return
	}
	sv.timeline(snap.Observation, page, state)
	v := baseView("supervisor", "Supervisor")
	v.Supervisor = sv
	v.Closed = snap.Instance.Closed
	h.render(w, r, http.StatusOK, "supervisor", v)
}

func inventory(s inspect.Snapshot) *supervisorView {
	sv := &supervisorView{
		Cursor: s.Observation.Cursor, PCRGeneration: s.Startup.PCRUpdateCounter,
		Keys: len(s.Persistent.Objects) + len(s.Startup.Objects),
		Live: len(s.Startup.Sessions), Saved: len(s.Startup.SavedSessions), Indices: len(s.Persistent.NV),
	}
	addObject := func(o inspect.Object, storage string) {
		if o.SequenceAlg != 0 {
			label := "Hash sequence · " + algLabel(o.SequenceAlg)
			if o.SequenceAlg == 0x10 {
				label = "Event sequence · active PCR banks"
			}
			sv.Items = append(sv.Items, entity{lifetime: o.Lifetime, Title: label, Address: formatHandle(o.Handle), Summary: "Transient slot", Explanation: "Updates feed a streaming hash. Completion releases this slot. Input bytes stay private."})
			return
		}
		note := "TPMT_PUBLIC identifies the object. Its Name binds the public area."
		if o.External {
			storage = "External public key"
			note += " Only public operations are available."
		}
		if len(o.Public.AuthPolicy) > 0 {
			note += " Required policy digest " + shortHexBytes(o.Public.AuthPolicy) + "."
		}
		if o.ParentLifetime > 0 {
			note += fmt.Sprintf(" Parent installation #%d.", o.ParentLifetime)
		}
		sv.Items = append(sv.Items, entity{lifetime: o.Lifetime, Title: storage + " · " + objectTypeLabel(o.Public.Type),
			Address: formatHandle(o.Handle), Summary: hierarchyLabel(o.Hierarchy) + " · " + algLabel(o.Public.NameAlg) + " · " + shortHexBytes(o.Name), Explanation: note})
	}
	for _, o := range s.Persistent.Objects {
		addObject(o, "Persistent")
	}
	for _, o := range s.Startup.Objects {
		addObject(o, "Loaded")
	}
	for _, session := range s.Startup.Sessions {
		sv.Items = append(sv.Items, entity{lifetime: session.Lifetime, Title: sessionTypeLabel(session.Type) + " session", Address: formatHandle(session.Handle),
			Summary: sessionSummary(session, s.Startup.PCRUpdateCounter), Explanation: "Session state tracks authorization across commands. A policy digest records assertions. It does not grant access on its own."})
	}
	for _, saved := range s.Startup.SavedSessions {
		sv.Items = append(sv.Items, entity{lifetime: saved.Lifetime, Title: "Saved session", Address: formatHandle(saved.Handle),
			Summary: fmt.Sprintf("TPMS_CONTEXT · sequence %d", saved.Sequence), Explanation: "This reserved slot has no loaded session. A restore receives a fresh lifetime."})
	}
	for _, nv := range s.Persistent.NV {
		kind := map[uint8]string{0: "Ordinary", 1: "Counter", 2: "Bits", 4: "Extend", 8: "PIN fail", 9: "PIN pass"}[nv.Kind]
		if kind == "" {
			kind = fmt.Sprintf("TPM_NT %d", nv.Kind)
		}
		if label := nvIndexLabel(nv); label != "NV index" {
			kind = label
		}
		flags := []string{fmt.Sprintf("%d B", nv.Size), yesNo(nv.Written, "written", "unwritten")}
		if nv.WriteLocked {
			flags = append(flags, "write locked")
		}
		if nv.ReadLocked {
			flags = append(flags, "read locked")
		}
		sv.Items = append(sv.Items, entity{nv: nv.Index, Title: "NV · " + kind, Address: formatIndex(nv.Index), Summary: strings.Join(flags, " · "),
			Explanation: "TPMS_NV_PUBLIC describes the current definition. History follows the address across definitions. Check DefineSpace and UndefineSpace before comparing events."})
	}
	return sv
}

func sessionSummary(s inspect.Session, generation uint32) string {
	fields := []string{algLabel(s.Hash)}
	if s.CommandCode != 0 {
		fields = append(fields, recordOperation(inspect.Record{Command: s.CommandCode}))
	}
	if s.PCRCounter != 0 {
		label := fmt.Sprintf("PCR generation %d", s.PCRCounter)
		if s.PCRCounter != generation {
			label += " (changed)"
		}
		fields = append(fields, label)
	}
	if s.Bound {
		fields = append(fields, "bound")
	}
	if s.SymmetricBits != 0 {
		fields = append(fields, fmt.Sprintf("AES-%d CFB", s.SymmetricBits))
	}
	if s.HasCPHash {
		fields = append(fields, "cpHash set")
	}
	if s.HasDeadline {
		fields = append(fields, "deadline set")
	}
	fields = append(fields, policyRestrictions(s)...)
	return strings.Join(fields, " · ")
}

func policyRestrictions(s inspect.Session) []string {
	var fields []string
	if s.Auditing {
		fields = append(fields, yesNo(s.ExclusiveAudit, "Exclusive TPM audit", "TPM audit"))
	}
	if s.RequiresPassword {
		fields = append(fields, "PolicyPassword")
	}
	if s.RequiresAuthValue {
		fields = append(fields, "PolicyAuthValue")
	}
	if s.HasNameHash {
		fields = append(fields, "nameHash set")
	}
	if s.HasTemplateHash {
		fields = append(fields, "templateHash set")
	}
	if s.Locality != 0 {
		fields = append(fields, fmt.Sprintf("Locality 0x%02x", s.Locality))
	}
	if s.ChecksNVWritten {
		fields = append(fields, yesNo(s.NVWritten, "NV must be written", "NV must be unwritten"))
	}
	return fields
}

// Capture is atomic on tpmsim. A split source may turn over between reads,
// or return a page with no stream identity. Never join by cursor alone.
func (sv *supervisorView) timeline(obs inspect.Observation, p inspect.Page, state string) {
	switch {
	case state == "disabled":
		sv.Warning = "Tracing is disabled. Only the current inventory is available."
		return
	case state != "ok":
		sv.Warning = "Trace unavailable. Showing the current inventory only."
		return
	case obs.Stream == "" || p.Stream != obs.Stream || p.LatestCursor != obs.Cursor || !p.Enabled:
		sv.Warning = "Trace and inventory do not share an observation boundary. Refresh to try again."
		return
	}
	if len(p.Records) == 0 {
		sv.Warning = "No trace records at this boundary."
		return
	}
	first := p.Records[0].Cursor
	sv.Window = fmt.Sprintf("#%d – #%d", first, obs.Cursor)
	if p.Expired || p.Missed > 0 || p.OldestCursor > 1 {
		sv.Warning = "Older records expired from the trace ring. This history is partial."
	} else if first > 1 {
		sv.Warning = fmt.Sprintf("Preview limited to the newest %d records. Open Commands for earlier history.", previewLimit)
	}
	for i := len(p.Records) - 1; i >= 0; i-- {
		r := p.Records[i]
		if r.Cursor == 0 || r.Cursor > obs.Cursor || (sv.Focus != nil && !sv.Focus.touchedBy(r)) {
			continue
		}
		event := describeEvent(r, obs.Stream)
		if event.Failed {
			sv.Refusals++
		}
		sv.Events = append(sv.Events, event)
	}
}

func refusalReason(result string, changed bool) string {
	switch {
	case result == "TPM_RC_REFERENCE_H0":
		return "The first handle refers to an object or session that is not loaded. Check earlier flushes and resets."
	case result == "TPM_RC_NV_LOCKED":
		return "A lock blocks this access. Read and write locks are independent."
	case changed:
		return "The response failed after recorded state changes."
	default:
		return ""
	}
}

func describeEvent(r inspect.Record, stream string) supervisorEvent {
	e := supervisorEvent{Cursor: r.Cursor, Operation: recordOperation(r), Link: fmt.Sprintf("/commands/%d?stream=%s", r.Cursor, url.QueryEscape(stream)), Truncated: r.Truncated}
	switch {
	case r.Kind == inspect.RecordLifecycle:
		e.Result = "Host"
	case r.RC == 0:
		e.Result = "OK"
	default:
		e.Failed = true
		e.Result = rcLabel(r.RC)
		e.Reason = refusalReason(e.Result, len(r.Effects) != 0)
	}
	var changes []string
	for _, effect := range r.Effects {
		label := effectLabel(effect.Kind)
		switch {
		case effect.NVIndex != 0:
			label += " " + formatIndex(effect.NVIndex)
		case effect.Kind == inspect.EffectPCR:
			label += fmt.Sprintf(" · %s [%d]", algLabel(effect.Bank), effect.PCRIndex)
		case effect.Lifetime > 0:
			label += fmt.Sprintf(" · life %d", effect.Lifetime)
		}
		changes = append(changes, label)
	}
	if len(changes) == 0 {
		for _, handle := range r.Handles {
			changes = append(changes, formatHandle(handle))
		}
	}
	e.Changes = strings.Join(changes, " · ")
	return e
}
