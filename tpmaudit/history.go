package tpmaudit

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

type auditHistory struct {
	Oldest string `json:",omitempty"`
	Events []auditEvent
	Notice string
}

// A history read fills an exact interval of the original stream. Never
// substitute newer commands when the ring has advanced or the TPM reopened.
func (h *auditHandler) readHistory(q url.Values) (auditHistory, int) {
	stream := q.Get("stream")
	first, err1 := strconv.ParseUint(q.Get("first"), 10, 64)
	last, err2 := strconv.ParseUint(q.Get("last"), 10, 64)
	if stream == "" || err1 != nil || err2 != nil || first == 0 || last < first || last-first >= previewLimit {
		return auditHistory{Notice: "Specify a stream and a valid range of events."}, http.StatusBadRequest
	}
	if h.source == nil {
		return auditHistory{Notice: "No observation source is configured."}, http.StatusServiceUnavailable
	}
	count := int(last-first) + 1
	page, err := h.source.TraceAfter(first-1, count)
	switch {
	case errors.Is(err, inspect.ErrDisabled):
		return auditHistory{Notice: "Command tracing is disabled."}, http.StatusGone
	case err != nil:
		return auditHistory{Notice: "Trace history is unavailable."}, http.StatusInternalServerError
	case page.Stream != stream:
		return auditHistory{Notice: "The simulator was reopened."}, http.StatusConflict
	case page.Expired || page.Missed != 0 || page.OldestCursor > first:
		return auditHistory{
			Oldest: strconv.FormatUint(page.OldestCursor, 10),
			Notice: "The trace buffer moved past this range. Refresh to see the retained events.",
		}, http.StatusGone
	case !page.Enabled || last > page.LatestCursor || len(page.Records) != count || !validWindow(page, last):
		return auditHistory{Notice: "The requested trace has a gap. Refresh the capture."}, http.StatusUnprocessableEntity
	}
	return auditHistory{Events: projectEvents(page.Records)}, http.StatusOK
}

func projectEvents(records []inspect.Record) []auditEvent {
	events := make([]auditEvent, len(records))
	for i, r := range records {
		events[i] = projectEvent(r)
	}
	return events
}
