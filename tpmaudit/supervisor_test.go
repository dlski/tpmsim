package tpmaudit

import (
	"net/http"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

func TestSupervisorCaptureAndStaleSelections(t *testing.T) {
	snap := emptySnapshot()
	snap.Observation.Stream = "active"
	snap.Observation.Cursor = 40
	snap.Startup.SavedSessions = []inspect.SavedSession{{Handle: 0x03000000, Lifetime: 11, Sequence: 9}}
	src := &previewSource{staticSource: &staticSource{snap: snap}}
	h := Handler(src)
	rr := serve(t, h, "GET", "/supervisor")
	if rr.Code != 200 || src.captures != 1 || src.traceCall != 0 || src.snapshotCall != 0 {
		t.Fatal("expected a single coherent capture")
	}
	requireContains(t, "inventory", rr.Body.String(), "TPMS_CONTEXT", "focus=life-11", "/commands/40?stream=active", "TPM2_ContextSave")
	for _, path := range []string{"/supervisor?focus=life-11", "/supervisor?stream=before&focus=life-11", "/supervisor?stream=active&focus=life-10", "/commands/40?stream=before"} {
		rr = serve(t, h, "GET", path)
		if rr.Code != http.StatusConflict {
			t.Errorf("%s = %d", path, rr.Code)
		}
		requireNotContains(t, "stale selection", rr.Body.String(), "TPM2_ContextSave")
	}
	for _, method := range []string{"POST", "DELETE"} {
		if rr = serve(t, h, method, "/supervisor"); rr.Code != http.StatusMethodNotAllowed {
			t.Error(method, rr.Code)
		}
	}
}

func TestSupervisorLifetimeAndNVHistory(t *testing.T) {
	snap := emptySnapshot()
	snap.Observation = inspect.Observation{Stream: "open", Enabled: true, Cursor: 9, Trace: inspect.TraceStatus{Enabled: true, LatestCursor: 9}}
	const handle, index = 0x03000002, 0x01500001
	snap.Startup.Sessions = []inspect.Session{{Lifetime: 7, Handle: handle, Type: inspect.SessionPolicy, PCRCounter: 4}}
	snap.Startup.PCRUpdateCounter = 5
	snap.Persistent.NV = []inspect.NV{{Index: index, Kind: 1, WriteLocked: true, Raw: []byte("hidden raw field")}}
	page := inspect.Page{Stream: "open", Enabled: true, OldestCursor: 3, LatestCursor: 9, Records: []inspect.Record{
		{Cursor: 3, CommandName: "earlier occupant", Handles: []uint32{handle}, HandleLifetimes: []uint64{5}},
		{Cursor: 4, CommandName: "parent", Effects: []inspect.Effect{{ParentLifetime: 7}}},
		{Cursor: 5, CommandName: "<start>", Effects: []inspect.Effect{{Lifetime: 7, Kind: inspect.EffectAllocated}}},
		{Cursor: 6, CommandName: "assert", Handles: []uint32{handle}, HandleLifetimes: []uint64{7}},
		{Cursor: 7, CommandName: "authorize", Sessions: []inspect.SessionRef{{Lifetime: 7, Handle: handle}}, Truncated: true},
		{Cursor: 8, CommandName: "lock", Effects: []inspect.Effect{{Kind: inspect.EffectNVWriteLocked, NVIndex: index}}},
		{Cursor: 9, CommandName: "increment", RC: 0x148, Handles: []uint32{index}},
	}}
	src := &staticSource{snap: snap, traceFn: func(uint64, int) (inspect.Page, error) { return page, nil }}
	h := Handler(src)
	get := func(path string) string {
		t.Helper()
		rr := serve(t, h, "GET", path)
		if rr.Code != 200 {
			t.Fatal(rr.Code)
		}
		return rr.Body.String()
	}
	life := get("/supervisor?stream=open&focus=life-7")
	requireContains(t, "life", life, "parent", "&lt;start&gt;", "assert", "authorize", "Partial record", "Older records expired", "PCR generation 4 (changed)", "4 shown")
	requireNotContains(t, "life", life, "earlier occupant", "<start>", "TPM_RC_NV_LOCKED", "hidden raw field")
	nv := get("/supervisor?stream=open&focus=nv-01500001")
	requireContains(t, "index", nv, "across definitions", "NV write locked", "TPM_RC_NV_LOCKED", "2 shown", "1 refused")
	requireNotContains(t, "index", nv, "earlier occupant", "&lt;start&gt;", "hidden raw field")
	page.Stream = "reopened"
	mismatch := get("/supervisor")
	requireContains(t, "stream", mismatch, "do not share an observation boundary")
	requireNotContains(t, "stream", mismatch, "TPM_RC_NV_LOCKED")
	if rr := serve(t, h, "GET", "/commands/9?stream=open"); rr.Code != http.StatusConflict {
		t.Fatal(rr.Code)
	}
	src.snap.Observation.Trace.Enabled = false
	calls := src.traceCall
	requireContains(t, "no trace", get("/supervisor"), "Tracing is disabled", "Saved slots", "NV · Counter")
	if src.traceCall != calls {
		t.Error("read disabled trace")
	}
}
