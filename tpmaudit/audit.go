package tpmaudit

import (
	"embed"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

// Only the interactive view needs scripts. Existing dashboard routes retain
// their server-rendered, script-free policy.
//
//go:embed auditui
var auditFiles embed.FS

func (h *auditHandler) audit(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	var body []byte
	var err error
	status := http.StatusOK
	switch r.URL.Path {
	case "/audit", "/audit/":
		header.Set("Content-Type", "text/html; charset=utf-8")
		body, err = auditFiles.ReadFile("auditui/index.html")
	case "/audit/capture":
		header.Set("Content-Type", "application/json")
		data, code := h.readAudit()
		status = code
		body, err = json.Marshal(data)
	case "/audit/style.css", "/audit/details.css", "/audit/inventory.css":
		header.Set("Content-Type", "text/css; charset=utf-8")
		body, err = auditFiles.ReadFile("auditui/" + r.URL.Path[len("/audit/"):])
	case "/audit/view.js", "/audit/ui.js", "/audit/rows.js", "/audit/trace.js",
		"/audit/timeline.js", "/audit/details.js", "/audit/inventory.js", "/audit/attributes.js":
		header.Set("Content-Type", "text/javascript; charset=utf-8")
		body, err = auditFiles.ReadFile("auditui/" + r.URL.Path[len("/audit/"):])
	case "/audit/dm-sans.woff2":
		header.Set("Content-Type", "font/woff2")
		body, err = auditFiles.ReadFile("auditui/dm-sans.woff2")
	default:
		h.notFound(w, r)
		return
	}
	if err != nil {
		h.notice(w, r, 500, "", "Audit view", "View unavailable", "Unable to prepare the audit view.")
		return
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// Decimal strings keep uint64 identifiers exact in browsers. No raw image,
// wire request, or complete inspect value crosses the HTTP boundary.
type auditCapture struct {
	Stream, Cursor, Oldest, Notice string
	Closed, Atomic, Tracing        bool
	Items                          []auditItem
	Events                         []auditEvent
}

func (h *auditHandler) readAudit() (auditCapture, int) {
	if h.source == nil {
		return auditCapture{Notice: "No observation source is configured."}, http.StatusServiceUnavailable
	}
	snap, page, state, err := h.capturePreview()
	if errors.Is(err, inspect.ErrDisabled) {
		return auditCapture{Notice: "Inspection is disabled. Open the simulator with Inspect or Trace."}, http.StatusOK
	}
	if err != nil {
		return auditCapture{Notice: "The device snapshot is unavailable."}, http.StatusInternalServerError
	}
	_, atomic := h.source.(captureSource)
	obs := snap.Observation
	c := auditCapture{
		Stream: obs.Stream, Cursor: strconv.FormatUint(obs.Cursor, 10), Oldest: strconv.FormatUint(obs.Trace.OldestCursor, 10),
		Closed: snap.Instance.Closed, Atomic: atomic, Tracing: obs.Trace.Enabled,
		Items: projectItems(snap), Events: []auditEvent{},
	}
	switch {
	case !c.Tracing:
		c.Notice = "Command tracing is disabled. The State tab shows the current snapshot."
	case state != "ok" || obs.Stream == "" || page.Stream != obs.Stream || page.LatestCursor != obs.Cursor || !page.Enabled:
		c.Notice = "Trace and snapshot could not be matched. Only the current state is shown."
	case len(page.Records) == 0 && obs.Cursor == 0:
		c.Notice = "No events recorded yet."
	case !validWindow(page):
		c.Notice = "The recent trace has a gap or an inconsistent cursor. Refresh for a new snapshot."
	default:
		if page.Expired || page.Missed > 0 || page.OldestCursor > 1 {
			c.Notice = "Earlier events expired from the trace buffer."
		}
		if page.Records[0].Cursor > page.OldestCursor {
			c.Notice += " Only the newest " + strconv.Itoa(len(page.Records)) + " events are shown."
		}
		for _, r := range page.Records {
			c.Events = append(c.Events, projectEvent(r))
		}
	}
	return c, http.StatusOK
}

// Never draw a gap between exchanges when an intervening record is missing.
func validWindow(p inspect.Page) bool {
	if len(p.Records) == 0 || len(p.Records) > previewLimit {
		return false
	}
	first := p.Records[0].Cursor
	if first == 0 || first < p.OldestCursor || p.Records[len(p.Records)-1].Cursor != p.LatestCursor {
		return false
	}
	for i, r := range p.Records {
		if r.Cursor == 0 || r.Cursor != first+uint64(i) {
			return false
		}
	}
	return true
}
