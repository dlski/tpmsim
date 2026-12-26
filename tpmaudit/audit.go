package tpmaudit

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

const previewLimit = 200

// Decimal strings keep uint64 identifiers exact in browsers. No raw image,
// wire request, or complete inspect value crosses the HTTP boundary.
type auditCapture struct {
	Stream, Cursor, Oldest, Notice string
	Closed, Atomic, Tracing        bool
	PageSize                       int
	Items                          []auditItem
	Events                         []auditEvent
}

func (h *auditHandler) readAudit() (auditCapture, int) {
	if h.source == nil {
		return auditCapture{Notice: "No observation source is configured."}, http.StatusServiceUnavailable
	}
	snap, page, err := h.capturePreview()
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
		PageSize: previewLimit, Items: projectItems(snap), Events: []auditEvent{},
	}
	switch {
	case !c.Tracing:
		c.Notice = "Command tracing is disabled. The State tab shows the current snapshot."
	case obs.Stream == "" || page.Stream != obs.Stream || page.LatestCursor != obs.Cursor || !page.Enabled:
		c.Notice = "Trace and snapshot could not be matched. Only the current state is shown."
	case len(page.Records) == 0 && obs.Cursor == 0:
		c.Notice = "No events recorded yet."
	case !validWindow(page, obs.Cursor):
		c.Notice = "The recent trace has a gap or an inconsistent cursor. Refresh for a new snapshot."
	default:
		if page.OldestCursor > 0 {
			c.Oldest = strconv.FormatUint(page.OldestCursor, 10)
		}
		if page.Expired || page.Missed > 0 || page.OldestCursor > 1 {
			c.Notice = "Earlier events expired from the trace buffer."
		}
		if page.Records[0].Cursor > page.OldestCursor {
			if c.Notice != "" {
				c.Notice += " "
			}
			c.Notice += "The newest " + strconv.Itoa(len(page.Records)) + " events are shown. Use Older to browse history."
		}
		c.Events = projectEvents(page.Records)
	}
	return c, http.StatusOK
}

// Never draw a gap between exchanges when an intervening record is missing.
func validWindow(p inspect.Page, last uint64) bool {
	if len(p.Records) == 0 || len(p.Records) > previewLimit {
		return false
	}
	first := p.Records[0].Cursor
	if first == 0 || first < p.OldestCursor || p.Records[len(p.Records)-1].Cursor != last {
		return false
	}
	for i, r := range p.Records {
		if r.Cursor == 0 || r.Cursor != first+uint64(i) {
			return false
		}
	}
	return true
}

type captureSource interface {
	Capture(int) (inspect.Snapshot, inspect.Page, error)
}

// A separate trace read can race with later commands. Cap it at the
// snapshot cursor and keep state available if history cannot be read.
func (h *auditHandler) capturePreview() (inspect.Snapshot, inspect.Page, error) {
	if src, ok := h.source.(captureSource); ok {
		return src.Capture(previewLimit)
	}
	snap, err := h.source.Snapshot()
	if err != nil || !snap.Observation.Trace.Enabled {
		return snap, inspect.Page{}, err
	}
	latest := snap.Observation.Trace.LatestCursor
	var after uint64
	if latest > previewLimit {
		after = latest - previewLimit
	}
	page, err := h.source.TraceAfter(after, previewLimit)
	if err != nil {
		return snap, inspect.Page{}, nil
	}
	if page.LatestCursor > latest {
		for len(page.Records) > 0 && page.Records[len(page.Records)-1].Cursor > latest {
			page.Records = page.Records[:len(page.Records)-1]
		}
		page.LatestCursor = latest
	}
	return snap, page, nil
}
