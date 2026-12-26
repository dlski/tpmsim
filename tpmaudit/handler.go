// Package tpmaudit serves a read-only browser view of public TPM state and trace records.
package tpmaudit

import (
	"embed"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

// Source supplies read-only observations to Handler. Snapshot and TraceAfter
// must return detached values that remain valid across subsequent calls.
type Source interface {
	Snapshot() (inspect.Snapshot, error)
	TraceAfter(cursor uint64, limit int) (inspect.Page, error)
}

//go:embed auditui
var auditFiles embed.FS

type auditHandler struct {
	source Source
}

// Handler serves Audit view at /audit and redirects / there. Mount it at the
// server root because assets use root-relative URLs. It issues no TPM commands.
func Handler(source Source) http.Handler { return &auditHandler{source: source} }

func (h *auditHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	header := w.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Referrer-Policy", "no-referrer")
	header.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		header.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body []byte
	var err error
	status := http.StatusOK
	switch r.URL.Path {
	case "/":
		header.Set("Location", "/audit")
		w.WriteHeader(http.StatusFound)
		return
	case "/audit/history":
		header.Set("Content-Type", "application/json")
		data, code := h.readHistory(r.URL.Query())
		status = code
		body, err = json.Marshal(data)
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
	case "/audit/history.js", "/audit/selection.js", "/audit/view.js", "/audit/ui.js", "/audit/rows.js", "/audit/trace.js",
		"/audit/timeline.js", "/audit/details.js", "/audit/inventory.js", "/audit/attributes.js":
		header.Set("Content-Type", "text/javascript; charset=utf-8")
		body, err = auditFiles.ReadFile("auditui/" + r.URL.Path[len("/audit/"):])
	case "/audit/dm-sans.woff2":
		header.Set("Content-Type", "font/woff2")
		body, err = auditFiles.ReadFile("auditui/dm-sans.woff2")
	default:
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	header.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}
