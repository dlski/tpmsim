// Package tpmaudit renders detached TPM inspection snapshots and bounded trace
// pages as read-only HTML views. It depends only on the
// inspect data contract and the standard library.
package tpmaudit

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

// Source supplies read-only observations to Handler. Snapshot and TraceAfter
// must return detached values that remain valid across subsequent calls.
type Source interface {
	Snapshot() (inspect.Snapshot, error)
	TraceAfter(cursor uint64, limit int) (inspect.Page, error)
}

//go:embed templates.html
var templatesHTML string

//go:embed supervisor.html
var supervisorHTML string

//go:embed style.css
var styleCSS string

var pageTemplates = template.Must(template.New("tpmaudit").Parse(templatesHTML + supervisorHTML))

type auditHandler struct {
	source Source
}

// Handler returns a read-only http.Handler for GET and HEAD. Mount it at the
// server root because links and assets use root-relative URLs. It issues no
// TPM commands and holds no lock while calling the source.
func Handler(source Source) http.Handler {
	return &auditHandler{source: source}
}

func (h *auditHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		h.notice(w, r, http.StatusMethodNotAllowed, "", "Method not allowed",
			"Method not allowed", "This viewer supports read-only GET and HEAD requests only.")
		return
	}
	q := r.URL.Query()
	switch {
	case r.URL.Path == "/audit" || strings.HasPrefix(r.URL.Path, "/audit/"):
		h.audit(w, r)
	case r.URL.Path == "/":
		snap, page, state, ok := h.loadPreview(w, r, "overview", "Overview")
		if !ok {
			return
		}
		var last *inspect.Record
		if state == "ok" {
			if len(page.Records) == 0 {
				state = "empty"
			} else {
				last = &page.Records[len(page.Records)-1]
				state = ""
			}
		}
		v := baseView("overview", "Overview")
		v.Closed = snap.Instance.Closed
		v.Overview = buildOverview(snap, last, state)
		h.render(w, r, http.StatusOK, "overview", v)
	case r.URL.Path == "/supervisor":
		h.supervisor(w, r, q)
	case r.URL.Path == "/keys":
		snap, page, state, ok := h.loadPreview(w, r, "keys", "Keys")
		if !ok {
			return
		}

		v := baseView("keys", "Keys")
		v.Closed = snap.Instance.Closed || page.Closed
		v.Keys = buildKeys(snap, page, state)
		h.render(w, r, http.StatusOK, "keys", v)
	case r.URL.Path == "/sessions":
		snap, page, state, ok := h.loadPreview(w, r, "sessions", "Policies & sessions")
		if !ok {
			return
		}

		v := baseView("sessions", "Policies & sessions")
		v.Closed = snap.Instance.Closed || page.Closed
		v.Sessions = buildSessions(snap, page, state, strings.TrimSpace(q.Get("object")))
		h.render(w, r, http.StatusOK, "sessions", v)
	case r.URL.Path == "/registers":
		snap, ok := h.loadSnapshot(w, r, "registers", "PCR & NV registers")
		if !ok {
			return
		}
		v := baseView("registers", "PCR & NV registers")
		v.Closed = snap.Instance.Closed
		v.Registers = buildRegisters(snap)
		h.render(w, r, http.StatusOK, "registers", v)
	case r.URL.Path == "/commands":
		if q.Has("detail") {
			h.commandDetail(w, r, q.Get("detail"), q)
			return
		}
		h.commands(w, r, q)
	case strings.HasPrefix(r.URL.Path, "/commands/"):
		rest := strings.TrimPrefix(r.URL.Path, "/commands/")
		if rest == "" || strings.Contains(rest, "/") {
			h.notFound(w, r)
			return
		}
		h.commandDetail(w, r, rest, q)
	default:
		h.notFound(w, r)
	}
}

func baseView(nav, title string) view {
	return view{Nav: nav, Title: title, Style: template.CSS(styleCSS)}
}

func (h *auditHandler) render(w http.ResponseWriter, r *http.Request, status int, name string, v view) {
	v.Style = template.CSS(styleCSS)
	var buf bytes.Buffer
	if err := pageTemplates.ExecuteTemplate(&buf, name, v); err != nil {
		http.Error(w, "view unavailable", http.StatusInternalServerError)
		return
	}
	hdr := w.Header()
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Content-Length", strconv.Itoa(buf.Len()))
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")
	hdr.Set("Referrer-Policy", "no-referrer")
	hdr.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'")
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func (h *auditHandler) loadSnapshot(w http.ResponseWriter, r *http.Request, nav, title string) (inspect.Snapshot, bool) {
	var snap inspect.Snapshot
	if h.source == nil {
		h.notice(w, r, http.StatusServiceUnavailable, nav, title, "View unavailable",
			"No observation source is configured.")
		return snap, false
	}
	var err error
	snap, err = h.source.Snapshot()
	if err != nil {
		h.snapshotError(w, r, nav, title, err)
	}
	return snap, err == nil
}

func (h *auditHandler) snapshotError(w http.ResponseWriter, r *http.Request, nav, title string, err error) {
	if errors.Is(err, inspect.ErrDisabled) {
		h.notice(w, r, http.StatusOK, nav, title, "Observation disabled", "This TPM was opened without inspection enabled. Reopen it with observation or tracing enabled to view state.")
		return
	}
	h.notice(w, r, http.StatusInternalServerError, nav, title, "View unavailable", "The observation source could not provide a snapshot.")
}

func (h *auditHandler) notice(w http.ResponseWriter, r *http.Request, status int, nav, title, heading, text string) {
	v := baseView(nav, title)
	v.NoticeTitle = heading
	v.NoticeText = text
	h.render(w, r, status, "notice", v)
}

func (h *auditHandler) notFound(w http.ResponseWriter, r *http.Request) {
	h.notice(w, r, http.StatusNotFound, "", "Not found", "Page not found",
		"The requested page does not exist in this viewer.")
}

// loadPreview prefers a single command boundary. For separate snapshot and
// trace reads, cap the preview at the snapshot cursor.
func (h *auditHandler) loadPreview(w http.ResponseWriter, r *http.Request, nav, title string) (inspect.Snapshot, inspect.Page, string, bool) {
	if h.source == nil {
		h.notice(w, r, http.StatusServiceUnavailable, nav, title, "View unavailable", "No observation source is configured.")
		return inspect.Snapshot{}, inspect.Page{}, "error", false
	}
	snap, page, state, err := h.capturePreview()
	if err != nil {
		h.snapshotError(w, r, nav, title, err)
	}
	return snap, page, state, err == nil
}

type captureSource interface {
	Capture(int) (inspect.Snapshot, inspect.Page, error)
}

func (h *auditHandler) capturePreview() (inspect.Snapshot, inspect.Page, string, error) {
	if src, ok := h.source.(captureSource); ok {
		snap, page, err := src.Capture(previewLimit)
		if err != nil {
			return snap, page, "error", err
		}
		if !page.Enabled {
			return snap, page, "disabled", nil
		}
		return snap, page, "ok", nil
	}
	snap, err := h.source.Snapshot()
	if err != nil {
		return snap, inspect.Page{}, "error", err
	}
	page, state := h.previewTrace(snap)
	return snap, page, state, nil
}

func (h *auditHandler) previewTrace(snap inspect.Snapshot) (inspect.Page, string) {
	if !snap.Observation.Trace.Enabled {
		return inspect.Page{}, "disabled"
	}
	if h.source == nil {
		return inspect.Page{}, "error"
	}
	latest := snap.Observation.Trace.LatestCursor
	var after uint64
	if latest > previewLimit {
		after = latest - previewLimit
	}
	page, err := h.source.TraceAfter(after, previewLimit)
	if err == nil && page.LatestCursor > latest {
		for len(page.Records) > 0 && page.Records[len(page.Records)-1].Cursor > latest {
			page.Records = page.Records[:len(page.Records)-1]
		}
		page.LatestCursor = latest
	}
	if errors.Is(err, inspect.ErrDisabled) {
		return page, "disabled"
	}
	if err != nil {
		return page, "error"
	}
	return page, "ok"
}

func (h *auditHandler) commands(w http.ResponseWriter, r *http.Request, q url.Values) {
	snap, ok := h.loadSnapshot(w, r, "commands", "Commands")
	if !ok {
		return
	}
	v := baseView("commands", "Commands")
	v.Closed = snap.Instance.Closed
	cv := &commandsView{}
	v.Commands = cv

	filter, notices := parseFilters(q)
	cv.Filters = filter.form
	cv.FilterNotices = notices
	cv.ActiveFilters = filter.active

	if !snap.Observation.Trace.Enabled {
		cv.TraceDisabled = true
		h.render(w, r, http.StatusOK, "commands", v)
		return
	}
	if h.source == nil {
		cv.TraceError = true
		h.render(w, r, http.StatusOK, "commands", v)
		return
	}
	cursor, _ := parseUintQuery(firstQuery(q, "cursor"), 64)
	limit := parseLimit(firstQuery(q, "limit"))
	page, err := h.source.TraceAfter(cursor, limit)
	if errors.Is(err, inspect.ErrDisabled) {
		cv.TraceDisabled = true
		h.render(w, r, http.StatusOK, "commands", v)
		return
	}
	if err != nil {
		cv.TraceError = true
		h.render(w, r, http.StatusOK, "commands", v)
		return
	}
	v.Closed = v.Closed || page.Closed
	fillCommands(cv, page, cursor, limit, filter)
	h.render(w, r, http.StatusOK, "commands", v)
}

func firstQuery(q url.Values, key string) string {
	if vs := q[key]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

func (h *auditHandler) commandDetail(w http.ResponseWriter, r *http.Request, raw string, q url.Values) {
	snap, ok := h.loadSnapshot(w, r, "commands", "Command detail")
	if !ok {
		return
	}
	if q.Has("stream") && (q.Get("stream") == "" || q.Get("stream") != snap.Observation.Stream) {
		h.staleFocus(w, r)
		return
	}
	cursor, valid := parseUintQuery(strings.TrimSpace(raw), 64)
	if !valid || cursor == 0 {
		h.notice(w, r, http.StatusNotFound, "commands", "Command detail", "Record not found",
			"The requested record cursor is not valid.")
		return
	}
	if !snap.Observation.Trace.Enabled {
		h.notice(w, r, http.StatusOK, "commands", "Command detail", "Tracing disabled",
			"Tracing is disabled for this open instance, so command detail is unavailable.")
		return
	}
	if h.source == nil {
		h.notice(w, r, http.StatusOK, "commands", "Command detail", "Record unavailable",
			"The observation source could not provide the record.")
		return
	}
	page, err := h.source.TraceAfter(cursor-1, 1)
	if errors.Is(err, inspect.ErrDisabled) {
		h.notice(w, r, http.StatusOK, "commands", "Command detail", "Tracing disabled",
			"Tracing is disabled for this open instance, so command detail is unavailable.")
		return
	}
	if err != nil {
		h.notice(w, r, http.StatusOK, "commands", "Command detail", "Record unavailable",
			"The trace could not be read for this record.")
		return
	}
	if q.Has("stream") && q.Get("stream") != page.Stream {
		h.staleFocus(w, r)
		return
	}
	for i := range page.Records {
		if page.Records[i].Cursor == cursor {
			v := baseView("commands", fmt.Sprintf("Command cursor %d", cursor))
			v.Closed = snap.Instance.Closed || page.Closed
			v.Detail = buildDetail(page.Records[i])
			h.render(w, r, http.StatusOK, "detail", v)
			return
		}
	}
	title := "Record unavailable"
	text := "The requested record is not present in the retained trace."
	switch {
	case page.Expired || (page.OldestCursor > 0 && cursor < page.OldestCursor):
		title = "Record expired"
		text = fmt.Sprintf("Cursor %d is older than the retained trace ring. Oldest retained cursor is %d and latest is %d; %d record(s) were missed.",
			cursor, page.OldestCursor, page.LatestCursor, page.Missed)
	case page.LatestCursor > 0 && cursor > page.LatestCursor:
		text = fmt.Sprintf("Cursor %d is newer than the latest observed record (latest cursor %d).",
			cursor, page.LatestCursor)
	case page.LatestCursor == 0:
		text = "No records have been observed yet."
	}
	h.notice(w, r, http.StatusNotFound, "commands", "Command detail", title, text)
}
