package tpmaudit

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

type staticSource struct {
	snap         inspect.Snapshot
	snapErr      error
	traceErr     error
	traceFn      func(cursor uint64, limit int) (inspect.Page, error)
	records      []inspect.Record
	oldest       uint64
	latest       uint64
	pageClosed   bool
	snapshotCall int
	traceCall    int
}

func (s *staticSource) Snapshot() (inspect.Snapshot, error) {
	s.snapshotCall++
	if s.snapErr != nil {
		return inspect.Snapshot{}, s.snapErr
	}
	return s.snap, nil
}

func (s *staticSource) TraceAfter(cursor uint64, limit int) (inspect.Page, error) {
	s.traceCall++
	if s.traceFn != nil {
		return s.traceFn(cursor, limit)
	}
	if s.traceErr != nil {
		return inspect.Page{}, s.traceErr
	}
	latest := s.latest
	oldest := s.oldest
	if latest == 0 {
		for _, r := range s.records {
			if r.Cursor > latest {
				latest = r.Cursor
			}
		}
	}
	if oldest == 0 {
		for _, r := range s.records {
			if oldest == 0 || r.Cursor < oldest {
				oldest = r.Cursor
			}
		}
	}
	page := inspect.Page{
		Closed:       s.pageClosed,
		OldestCursor: oldest,
		LatestCursor: latest,
	}
	if len(s.records) > 0 && oldest > 0 && cursor < oldest-1 {
		page.Expired = true
		page.Missed = oldest - cursor - 1
	}
	for _, r := range s.records {
		if r.Cursor <= cursor || (oldest > 0 && r.Cursor < oldest) {
			continue
		}
		page.Records = append(page.Records, r)
		if limit > 0 && len(page.Records) >= limit {
			break
		}
	}
	return page, nil
}

func emptySnapshot() inspect.Snapshot {
	return inspect.Snapshot{
		Instance: inspect.Instance{
			Limits: inspect.Limits{
				NVBufferMax:    1024,
				NVIndexMax:     2048,
				MaxObjects:     3,
				MaxSessions:    3,
				MaxCommandSize: 4096,
				PCRCount:       24,
			},
		},
		Observation: inspect.Observation{
			Enabled: true,
			Trace: inspect.TraceStatus{
				Enabled:  true,
				Capacity: 16,
			},
		},
	}
}

func populatedSnapshot() inspect.Snapshot {
	return inspect.Snapshot{
		Instance: inspect.Instance{
			Profile: inspect.Profile{NVBufferMax: 768},
			Limits: inspect.Limits{
				NVBufferMax:    768,
				NVIndexMax:     2048,
				MaxObjects:     5,
				MaxSessions:    4,
				MaxCommandSize: 4096,
				PCRCount:       24,
				PCRBanks:       []uint16{0x000B, 0x000C},
			},
			Algorithms: []inspect.Algorithm{
				{Alg: 0x000B, Attributes: 0x0004},
				{Alg: 0x0001, Attributes: 0x0001 | 0x0100},
			},
		},
		Persistent: inspect.Persistent{
			Vendor: inspect.Vendor{
				Manufacturer:    "TEST",
				Model:           "Fixture TP",
				FirmwareVersion: 0x0002000000000003,
				SpecRevision:    185,
			},
			ClockMS:      1500,
			ResetCount:   2,
			RestartCount: 1,
			Safe:         true,
			Shutdown:     1,
			Lockout: inspect.Lockout{
				FailureCount:     1,
				LockoutCounterMS: 250,
				LockoutTimerMS:   1000,
			},
			EKs: []inspect.EK{
				{
					Alg:     inspect.EKRSA2048,
					NVIndex: 0x01C00002,
					Name:    []byte{0x00, 0x0B, 0xAA, 0xBB},
					Public: inspect.Public{
						Raw:        []byte("SECRET_RAW_EK_MARKER"),
						Type:       0x0001,
						NameAlg:    0x000B,
						Attributes: 0x00010000 | 0x00040000,
						AuthPolicy: []byte{0x01, 0x02, 0x03, 0x04},
					},
				},
				{
					Alg:     inspect.EKECCP256,
					NVIndex: 0x01C0000A,
					Name:    []byte{0x00, 0x0B, 0xCC, 0xDD},
					Public: inspect.Public{
						Type:       0x0023,
						NameAlg:    0x000B,
						Attributes: 0x00010000,
						AuthPolicy: []byte{0x05, 0x06},
					},
				},
			},
			NV: []inspect.NV{
				{
					Index:         0x01C0000A,
					ProvisionedEK: true,
					Name:          []byte{0x00, 0x0B, 0x0C, 0x0E},
					NameAlg:       0x000B,
					Size:          798,
					Attributes:    0x62072001,
					Written:       true,
					Raw:           []byte("SECRET_RAW_NV_MARKER"),
				},
				{
					Index:      0x01500020,
					Name:       []byte{0x00, 0x0B, 0x0C, 0x0D},
					NameAlg:    0x000B,
					Size:       16,
					Attributes: 0x02040004,
					Written:    false,
					AuthPolicy: []byte{0xDE, 0xAD, 0xBE, 0xEF},
					Raw:        []byte("SECRET_RAW_NV_MARKER"),
				},
			},
			Objects: []inspect.Object{
				{
					Lifetime:  9,
					Handle:    0x81000001,
					Name:      []byte{0x00, 0x0B, 0xFA, 0xCE},
					Parent:    0x4000000B,
					Hierarchy: 0x4000000B,
					Public: inspect.Public{
						Raw:        []byte("SECRET_RAW_PERSISTENT_MARKER"),
						Type:       0x0001,
						NameAlg:    0x000B,
						Attributes: 0x00010000 | 0x00040000,
						AuthPolicy: []byte{0x0A, 0x0B},
					},
				},
			},
		},
		Startup: inspect.Startup{
			Objects: []inspect.Object{
				{
					Lifetime:  3,
					Handle:    0x80000000,
					Name:      []byte{0x00, 0x0B, 0x01, 0x02},
					Parent:    0x4000000B,
					Hierarchy: 0x4000000B,
					Public: inspect.Public{
						Raw:        []byte("SECRET_RAW_OBJ_MARKER"),
						Type:       0x0023,
						NameAlg:    0x000B,
						Attributes: 0x00100010 | 0x00040000,
						AuthPolicy: []byte{0x01, 0x02, 0x03, 0x04},
						Scheme:     0x0018,
						SchemeHash: 0x000B,
					},
				},
			},
			Sessions: []inspect.Session{
				{Lifetime: 2, Handle: 0x03000000, Type: inspect.SessionPolicy, Hash: 0x000B, PolicyDigest: []byte{0x01, 0x02, 0x03, 0x04}},
				{Lifetime: 4, Handle: 0x03000001, Type: inspect.SessionTrial, Hash: 0x000C, PolicyDigest: []byte{0x09, 0x09}},
			},
			PCRs: []inspect.PCR{
				{Bank: 0x000C, Index: 0, Value: bytes.Repeat([]byte{0xCD}, 32)},
				{Bank: 0x000B, Index: 1, Value: bytes.Repeat([]byte{0x02}, 32)},
				{Bank: 0x000B, Index: 0, Value: bytes.Repeat([]byte{0xAB}, 32)},
			},
			PCRUpdateCounter: 7,
		},
		Observation: inspect.Observation{
			Enabled:      true,
			LastLifetime: 7,
			Cursor:       8,

			Trace: inspect.TraceStatus{
				Enabled:      true,
				Capacity:     32,
				Retained:     8,
				OldestCursor: 1,
				LatestCursor: 8,
			},
		},
	}
}

func populatedRecords() []inspect.Record {
	return []inspect.Record{
		{
			Cursor:      1,
			Kind:        inspect.RecordCommand,
			Command:     0x0000014E,
			CommandName: "TPM2_NV_Read",
			Seq:         1,
			Handles:     []uint32{0x40000001, 0x01C00002},
			Sessions:    []inspect.SessionRef{{Handle: 0x03000000, Lifetime: 2}},
			RequestLen:  22,
			ResponseLen: 38,
			RC:          0,
			ClockMS:     1500,
		},
		{
			Cursor:      2,
			Kind:        inspect.RecordCommand,
			Command:     0x00000151,
			CommandName: "TPM2_PolicySecret",
			Seq:         2,
			Handles:     []uint32{0x4000000B, 0x03000000},
			Sessions:    []inspect.SessionRef{{Handle: 0x03000000, Lifetime: 2}},
			RequestLen:  40,
			ResponseLen: 30,
			RC:          0,
			ClockMS:     1510,
			Effects: []inspect.Effect{
				{Kind: inspect.EffectPolicyDigest, Handle: 0x03000000, Lifetime: 2, Digest: []byte{0xAA, 0xBB, 0xCC}},
			},
		},
		{
			Cursor:      3,
			Kind:        inspect.RecordCommand,
			Command:     0x00000153,
			CommandName: "TPM2_Create",
			Seq:         3,
			Handles:     []uint32{0x80000000},
			Sessions:    []inspect.SessionRef{{Handle: 0x03000001, Lifetime: 4}},
			RequestLen:  60,
			ResponseLen: 80,
			RC:          0,
			ClockMS:     1520,
			Effects: []inspect.Effect{
				{Kind: inspect.EffectCreated, ParentLifetime: 3, Name: []byte{0x00, 0x0B, 0xDE, 0xAD}},
			},
		},
		{
			Cursor:      4,
			Kind:        inspect.RecordCommand,
			Command:     0x00000157,
			CommandName: "TPM2_Load",
			Seq:         4,
			Handles:     []uint32{0x80000000},
			Sessions:    []inspect.SessionRef{{Handle: 0x03000001, Lifetime: 4}},
			RequestLen:  70,
			ResponseLen: 30,
			RC:          0x098E,
			ClockMS:     1530,
			Faults:      []string{"retry"},
			Truncated:   true,
			Effects: []inspect.Effect{
				{Kind: inspect.EffectAllocated, Handle: 0x80000001, Lifetime: 5, ParentLifetime: 3, Name: []byte{0x00, 0x0B, 0xBE, 0xEF}},
			},
		},
		{
			Cursor:      5,
			Kind:        inspect.RecordCommand,
			Command:     0x00000165,
			CommandName: "TPM2_FlushContext",
			Seq:         5,
			Handles:     []uint32{0x80000001},
			RequestLen:  14,
			ResponseLen: 10,
			RC:          0,
			ClockMS:     1540,
			Effects: []inspect.Effect{
				{Kind: inspect.EffectFlushed, Handle: 0x80000001, Lifetime: 5, Name: []byte{0x00, 0x0B, 0xBE, 0xEF}},
			},
		},
		{
			Cursor:      6,
			Kind:        inspect.RecordCommand,
			Command:     0x00000151,
			CommandName: "TPM2_PolicySecret",
			Seq:         6,
			Handles:     []uint32{0x4000000B, 0x03000000},
			Sessions:    []inspect.SessionRef{{Handle: 0x03000000, Lifetime: 2}},
			RequestLen:  40,
			ResponseLen: 20,
			RC:          0,
			ClockMS:     1550,
			Effects: []inspect.Effect{
				{Kind: inspect.EffectContinued, Handle: 0x03000000, Lifetime: 2},
			},
		},
		{
			Cursor:      7,
			Kind:        inspect.RecordCommand,
			Command:     0x00000165,
			CommandName: "TPM2_FlushContext",
			Seq:         7,
			Handles:     []uint32{0x03000002},
			RequestLen:  14,
			ResponseLen: 10,
			RC:          0,
			ClockMS:     1560,
			Effects: []inspect.Effect{
				{Kind: inspect.EffectFlushed, Handle: 0x03000002, Lifetime: 6},
			},
		},
		{
			Cursor:      8,
			Kind:        inspect.RecordLifecycle,
			Lifecycle:   inspect.LifecycleReset,
			CommandName: inspect.LifecycleReset,
			ClockMS:     2000,
			RC:          0,
		},
	}
}

func serve(t *testing.T, h http.Handler, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func requireContains(t *testing.T, label, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s: response does not contain %q", label, want)
		}
	}
}

func requireNotContains(t *testing.T, label, body string, unwanted ...string) {
	t.Helper()
	for _, bad := range unwanted {
		if strings.Contains(body, bad) {
			t.Errorf("%s: response unexpectedly contains %q", label, bad)
		}
	}
}

func TestEmptyStatesAndTraceDisabled(t *testing.T) {
	src := &staticSource{snap: emptySnapshot()}
	h := Handler(src)

	cases := []struct {
		path string
		want []string
	}{
		{"/", []string{"Overview", "No algorithms reported", "0 / 3", "Tracing is enabled; no records have been observed yet."}},
		{"/keys", []string{"No manufactured EKs reported", "No persistent objects reported", "No transient objects loaded", "No retained events yet"}},
		{"/sessions", []string{"No active sessions", "No policy-bearing targets", "No retained events yet", "Digest equality alone does not establish authorization."}},
		{"/registers", []string{"No PCR values reported", "No NV indices defined"}},
		{"/commands", []string{"No commands observed yet", "Trace records", "limit 200"}},
	}
	for _, tc := range cases {
		rr := serve(t, h, http.MethodGet, tc.path)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", tc.path, rr.Code)
		}
		requireContains(t, "empty "+tc.path, rr.Body.String(), tc.want...)
	}

	// Tracing disabled is distinct from enabled-but-empty.
	emptyOff := emptySnapshot()
	emptyOff.Observation.Trace.Enabled = false
	srcOff := &staticSource{snap: emptyOff}
	hOff := Handler(srcOff)
	for _, path := range []string{"/keys", "/sessions", "/commands"} {
		rr := serve(t, hOff, http.MethodGet, path)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s (trace off): status %d", path, rr.Code)
		}
		requireContains(t, "trace off "+path, rr.Body.String(), "Tracing is disabled")
	}
	rr := serve(t, hOff, http.MethodGet, "/")
	requireContains(t, "trace off overview", rr.Body.String(), "Tracing is disabled for this open instance.")
	rr = serve(t, hOff, http.MethodGet, "/commands/1")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET detail (trace off): status %d", rr.Code)
	}
	requireContains(t, "trace off detail", rr.Body.String(), "Tracing disabled")
	if srcOff.traceCall != 0 {
		t.Fatalf("TraceAfter called %d times while trace is disabled", srcOff.traceCall)
	}
}

func TestPopulatedPages(t *testing.T) {
	src := &staticSource{snap: populatedSnapshot(), records: populatedRecords()}
	h := Handler(src)

	rr := serve(t, h, http.MethodGet, "/")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /: status %d", rr.Code)
	}
	overview := rr.Body.String()
	requireContains(t, "overview", overview,
		"TEST", "Fixture TP", "0x00020000_00000003", "1.85 (185)",
		"768 bytes", "1.500 s (1500 ms)", "Reset count", "Restart count",
		"Safe: Yes", "Not locked out", "SHA-256", "RSA",
		"aria-label=\"Loaded objects\"", "aria-label=\"Loaded sessions\"",
		"aria-label=\"Trace ring\"", "Host reset", "/commands/8",
		"1 / 5", "1 persistent object(s)")
	requireNotContains(t, "overview capacity", overview, "2 / 5")

	rr = serve(t, h, http.MethodGet, "/keys")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /keys: status %d", rr.Code)
	}
	keys := rr.Body.String()
	requireContains(t, "keys", keys,
		"RSA-2048 (L-1)", "ECC P-256 (L-2)", "Persistent", "000baabb",
		"Persistent objects", "Persistent object", "0x81000001", "000bface",
		"0a0b", "Loaded transient objects",
		"0x80000000", "#3", "fixedParent", "restricted", "sign",
		"01020304", "Object created (wrapped, not loaded)",
		"Object loaded / installed", "Object flushed", "0x80000001")

	rr = serve(t, h, http.MethodGet, "/sessions")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /sessions: status %d", rr.Code)
	}
	sessions := rr.Body.String()
	requireContains(t, "sessions", sessions,
		"Active sessions", "Policy", "Trial", "SHA-256", "01020304",
		"Compare sessions", "Policy digest updated", "Session continued (nonce rotated)",
		"Session flushed", "Digest equality alone does not establish authorization.",
		"#6", "0x03000002")

	rr = serve(t, h, http.MethodGet, "/sessions?object=object-3")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /sessions?object=object-3: status %d", rr.Code)
	}
	compare := rr.Body.String()
	requireContains(t, "session compare", compare,
		"Policy digest comparison", "Digest matches", "Different",
		"Transient object", "01020304", "0909")

	rr = serve(t, h, http.MethodGet, "/sessions?object=missing")
	requireContains(t, "session compare missing", rr.Body.String(), "was not found in this snapshot")

	rr = serve(t, h, http.MethodGet, "/registers")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /registers: status %d", rr.Code)
	}
	registers := rr.Body.String()
	requireContains(t, "registers", registers,
		"PCR update counter", "7", "SHA-256", "0x000B", "0x000C", "abababab",
		"id=\"pcr-000b-0\"", "EK certificate · ECC P-256 (L-2)",
		"0x01C0000A", "798 bytes", "Written", "Not written",
		"id=\"nv-01c0000a\"", "NO_DA", "deadbeef", "000b0c0d")

	rr = serve(t, h, http.MethodGet, "/commands")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /commands: status %d", rr.Code)
	}
	commands := rr.Body.String()
	requireContains(t, "commands", commands,
		"TPM2_NV_Read", "TPM2_PolicySecret", "TPM2_Create", "TPM2_Load",
		"TPM2_FlushContext", "Host reset", "TPM_RC_SUCCESS", "TPM_RC_AUTH_FAIL",
		"0x98E", "retry", "Policy digest updated", "Session continued (nonce rotated)",
		"Created (not loaded)", "Truncated", "session_lifetime=2",
		"Cursors 1–8")
}

func TestFiltersAndGaps(t *testing.T) {
	src := &staticSource{snap: populatedSnapshot(), records: populatedRecords()}
	h := Handler(src)

	rr := serve(t, h, http.MethodGet, "/commands?op=NV_Read")
	body := rr.Body.String()
	requireContains(t, "op filter", body, "TPM2_NV_Read", "1 of 8 fetched")
	requireNotContains(t, "op filter", body, "TPM2_PolicySecret", "TPM2_Create")

	rr = serve(t, h, http.MethodGet, "/commands?handle=0x80000001")
	body = rr.Body.String()
	requireContains(t, "handle filter", body, "TPM2_Load", "TPM2_FlushContext")
	requireNotContains(t, "handle filter", body, "TPM2_NV_Read")

	rr = serve(t, h, http.MethodGet, "/commands?session=0x03000001&session_lifetime=4")
	body = rr.Body.String()
	requireContains(t, "session filter", body, "TPM2_Create", "TPM2_Load")
	requireNotContains(t, "session filter", body, "TPM2_NV_Read")

	// The same handle with a different lifetime must not match another
	// installation's session.
	rr = serve(t, h, http.MethodGet, "/commands?session=0x03000000&session_lifetime=4")
	body = rr.Body.String()
	requireContains(t, "session lifetime filter", body, "No records match these filters")
	requireNotContains(t, "session lifetime filter", body, "TPM2_NV_Read", "TPM2_PolicySecret")

	rr = serve(t, h, http.MethodGet, "/commands?session=0x03000000")
	body = rr.Body.String()
	requireContains(t, "session handle filter", body, "TPM2_NV_Read", "TPM2_PolicySecret")
	requireNotContains(t, "session handle filter", body, "TPM2_Create")

	rr = serve(t, h, http.MethodGet, "/commands?result=success")
	body = rr.Body.String()
	requireContains(t, "success filter", body, "TPM2_NV_Read", "TPM2_Create")
	requireNotContains(t, "success filter", body, "TPM2_Load", "Host reset", "TPM_RC_AUTH_FAIL")

	rr = serve(t, h, http.MethodGet, "/commands?result=error")
	body = rr.Body.String()
	requireContains(t, "error filter", body, "TPM2_Load", "TPM_RC_AUTH_FAIL", "retry")
	requireNotContains(t, "error filter", body, "TPM2_NV_Read", "TPM2_Create")

	rr = serve(t, h, http.MethodGet, "/commands?handle=not-a-number&result=weird")
	body = rr.Body.String()
	requireContains(t, "invalid filters", body,
		"Handle filter must be a hexadecimal or decimal number and was ignored.",
		"Result filter must be success or error and was ignored.",
		"TPM2_NV_Read")

	rr = serve(t, h, http.MethodGet, "/commands?limit=2")
	body = rr.Body.String()
	requireContains(t, "pagination", body, "Next records", "cursor=2", "limit=2", "2 of 2 fetched")
	requireNotContains(t, "pagination", body, "TPM2_Create")

	// A wrapped ring reports the gap relative to the reader's cursor.
	gapSrc := &staticSource{
		snap:    populatedSnapshot(),
		records: populatedRecords(),
		oldest:  4,
		latest:  8,
	}
	gapHandler := Handler(gapSrc)
	rr = serve(t, gapHandler, http.MethodGet, "/commands")
	body = rr.Body.String()
	requireContains(t, "gap", body, "Trace gap", "3 record(s) were missed", "oldest retained cursor 4")

	rr = serve(t, gapHandler, http.MethodGet, "/commands/2")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET expired detail: status %d, want 404", rr.Code)
	}
	requireContains(t, "expired detail", rr.Body.String(), "Record expired", "Cursor 2 is older than the retained trace ring", "Oldest retained cursor is 4")
}

func TestDetailPathQueryAndLifecycle(t *testing.T) {
	src := &staticSource{snap: populatedSnapshot(), records: populatedRecords()}
	h := Handler(src)

	for _, target := range []string{"/commands/2", "/commands?detail=2"} {
		rr := serve(t, h, http.MethodGet, target)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", target, rr.Code)
		}
		body := rr.Body.String()
		requireContains(t, "detail "+target, body,
			"Command detail", "Record #2", "TPM2_PolicySecret", "0x00000151",
			"TPM_RC_SUCCESS", "0x000", "Policy digest updated", "aabbcc",
			"0x03000000", "#2", "session_lifetime=2",
			"Referenced as session lifetime #2.", "No device lifetime for this handle.",
			"Observation lifetime assigned on installation")
	}

	rr := serve(t, h, http.MethodGet, "/commands/4")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /commands/4: status %d", rr.Code)
	}
	body := rr.Body.String()
	requireContains(t, "error detail", body,
		"TPM2_Load", "TPM_RC_AUTH_FAIL", "0x98E", "retry",
		"Some fields truncated", "Allocated", "0x80000001", "#5", "#3",
		"000bbeef", "Effects remain visible even if response authorization later failed",
		"session_lifetime=4", "No device lifetime for this handle.")

	rr = serve(t, h, http.MethodGet, "/commands/8")
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /commands/8: status %d", rr.Code)
	}
	body = rr.Body.String()
	requireContains(t, "lifecycle detail", body,
		"Host lifecycle event", "Host reset", "This record carried no handles.",
		"No session references were recorded for this record.",
		"No faults fired for this record.", "No public effects recorded")
	requireNotContains(t, "lifecycle detail", body, "TPM_RC_SUCCESS")

	rr = serve(t, h, http.MethodGet, "/commands/99")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET /commands/99: status %d, want 404", rr.Code)
	}
	requireContains(t, "detail new cursor", rr.Body.String(), "Record unavailable", "newer than the latest observed record")

	rr = serve(t, h, http.MethodGet, "/commands/not-a-cursor")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET /commands/not-a-cursor: status %d, want 404", rr.Code)
	}
	requireContains(t, "detail invalid cursor", rr.Body.String(), "Record not found", "cursor is not valid")

	// A detail request for a cursor that is beyond the retained page but not
	// present must not invent a record.
	srcEmpty := &staticSource{snap: populatedSnapshot(), records: nil, latest: 0}
	rr = serve(t, Handler(srcEmpty), http.MethodGet, "/commands/1")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET detail with empty trace: status %d, want 404", rr.Code)
	}
	requireContains(t, "detail empty trace", rr.Body.String(), "Record unavailable", "No records have been observed yet.")
}

func TestDisabledClosedAndErrors(t *testing.T) {
	disabled := &staticSource{snapErr: inspect.ErrDisabled}
	hDisabled := Handler(disabled)
	for _, path := range []string{"/", "/keys", "/sessions", "/registers", "/commands", "/commands/2"} {
		rr := serve(t, hDisabled, http.MethodGet, path)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s (disabled): status %d", path, rr.Code)
		}
		requireContains(t, "disabled "+path, rr.Body.String(), "Observation disabled", "without inspection enabled")
	}
	if disabled.traceCall != 0 {
		t.Fatalf("TraceAfter called %d times on disabled observation", disabled.traceCall)
	}

	closedSnap := populatedSnapshot()
	closedSnap.Instance.Closed = true
	closed := &staticSource{snap: closedSnap, records: populatedRecords(), pageClosed: true}
	hClosed := Handler(closed)
	dataWants := map[string]string{
		"/":           "Host reset",
		"/keys":       "RSA-2048 (L-1)",
		"/sessions":   "Active sessions",
		"/registers":  "deadbeef",
		"/commands":   "TPM2_NV_Read",
		"/commands/2": "TPM2_PolicySecret",
	}
	for path, want := range dataWants {
		rr := serve(t, hClosed, http.MethodGet, path)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s (closed): status %d", path, rr.Code)
		}
		requireContains(t, "closed "+path, rr.Body.String(), "Closed.", "last retained view", want)
	}

	// Closed with tracing disabled still keeps the snapshot and the closed banner.
	closedOffSnap := emptySnapshot()
	closedOffSnap.Instance.Closed = true
	closedOffSnap.Observation.Trace.Enabled = false
	rr := serve(t, Handler(&staticSource{snap: closedOffSnap}), http.MethodGet, "/commands")
	requireContains(t, "closed trace off", rr.Body.String(), "Closed.", "Tracing is disabled")

	// A source error is reported generically and never echoed.
	marker := "SECRET_ERROR_TEXT_4c21"
	fatal := &staticSource{snapErr: errors.New("boom " + marker)}
	rr = serve(t, Handler(fatal), http.MethodGet, "/")
	if rr.Code != http.StatusInternalServerError {
		t.Fatalf("GET / (source error): status %d, want 500", rr.Code)
	}
	requireContains(t, "source error", rr.Body.String(), "View unavailable", "could not provide a snapshot")
	requireNotContains(t, "source error", rr.Body.String(), marker, "boom")
}

func TestEscaping(t *testing.T) {
	snap := populatedSnapshot()
	snap.Persistent.Vendor.Model = `<script>alert("model")</script>`
	snap.Persistent.Vendor.Manufacturer = `A&B<`
	records := populatedRecords()
	records[0].CommandName = `<img src=x onerror=alert(1)>`
	records[0].Faults = []string{`<script>alert("fault")</script>`}
	records[0].Effects = []inspect.Effect{{Kind: `<b onmouseover=alert(2)>weird</b>`}}

	src := &staticSource{snap: snap, records: records}
	h := Handler(src)

	rr := serve(t, h, http.MethodGet, "/")
	body := rr.Body.String()
	requireContains(t, "escape overview", body, "&lt;script&gt;")
	requireNotContains(t, "escape overview", body, `<script>alert("model")</script>`, `<script>`)

	rr = serve(t, h, http.MethodGet, "/commands")
	body = rr.Body.String()
	requireContains(t, "escape commands", body,
		"&lt;img src=x onerror=alert(1)&gt;",
		"&lt;script&gt;alert(",
		"&lt;b onmouseover=alert(2)&gt;weird&lt;/b&gt;")
	requireNotContains(t, "escape commands", body,
		`<img src=x`, `<script>alert("fault")</script>`, `<b onmouseover`)

	rr = serve(t, h, http.MethodGet, "/keys")
	requireNotContains(t, "escape keys", rr.Body.String(), "<script>", "<img")
}

func TestNoLeakage(t *testing.T) {
	marker := "PRIVATE_MATERIAL_7f3c9a"
	snap := populatedSnapshot()
	snap.Persistent.EKs[0].Public.Raw = []byte(marker)
	snap.Persistent.NV[0].Raw = []byte(marker)
	snap.Persistent.Objects[0].Public.Raw = []byte(marker)
	snap.Startup.Objects[0].Public.Raw = []byte(marker)
	src := &staticSource{snap: snap, records: populatedRecords()}
	h := Handler(src)

	for _, path := range []string{"/", "/keys", "/sessions", "/registers", "/commands", "/commands/2", "/commands/4"} {
		rr := serve(t, h, http.MethodGet, path)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, rr.Code)
		}
		body := rr.Body.String()
		requireNotContains(t, "leak "+path, body, marker, "SECRET_RAW_EK_MARKER", "SECRET_RAW_NV_MARKER", "SECRET_RAW_OBJ_MARKER", "SECRET_RAW_PERSISTENT_MARKER")
	}

	traceMarker := "SECRET_TRACE_ERROR_9b12"
	traceErr := &staticSource{snap: populatedSnapshot(), traceErr: errors.New("trace failed: " + traceMarker)}
	hTraceErr := Handler(traceErr)
	rr := serve(t, hTraceErr, http.MethodGet, "/commands")
	requireContains(t, "trace error commands", rr.Body.String(), "Trace unavailable")
	requireNotContains(t, "trace error commands", rr.Body.String(), traceMarker, "trace failed")
	rr = serve(t, hTraceErr, http.MethodGet, "/keys")
	requireContains(t, "trace error keys", rr.Body.String(), "Trace history unavailable")
	requireNotContains(t, "trace error keys", rr.Body.String(), traceMarker)
	rr = serve(t, hTraceErr, http.MethodGet, "/sessions")
	requireContains(t, "trace error sessions", rr.Body.String(), "Trace history unavailable")
	requireNotContains(t, "trace error sessions", rr.Body.String(), traceMarker)
	rr = serve(t, hTraceErr, http.MethodGet, "/commands/2")
	requireContains(t, "trace error detail", rr.Body.String(), "Record unavailable")
	requireNotContains(t, "trace error detail", rr.Body.String(), traceMarker, "trace failed")
}

func TestMethodsAssetsAndRouting(t *testing.T) {
	src := &staticSource{snap: populatedSnapshot(), records: populatedRecords()}
	h := Handler(src)

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		rr := serve(t, h, method, "/")
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s /: status %d, want 405", method, rr.Code)
		}
		if got := rr.Header().Get("Allow"); got != "GET, HEAD" {
			t.Fatalf("%s /: Allow = %q", method, got)
		}
		requireContains(t, "method "+method, rr.Body.String(), "Method not allowed", "read-only GET and HEAD")
	}
	if src.snapshotCall != 0 || src.traceCall != 0 {
		t.Fatalf("source called for rejected methods: snapshot=%d trace=%d", src.snapshotCall, src.traceCall)
	}

	rr := serve(t, h, http.MethodHead, "/")
	if rr.Code != http.StatusOK {
		t.Fatalf("HEAD /: status %d", rr.Code)
	}
	if rr.Body.Len() != 0 {
		t.Fatalf("HEAD / returned %d body bytes", rr.Body.Len())
	}
	if !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("HEAD / Content-Type = %q", rr.Header().Get("Content-Type"))
	}
	if rr.Header().Get("Content-Length") == "" {
		t.Fatal("HEAD / did not set Content-Length")
	}
	if rr.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("HEAD / did not set Content-Security-Policy")
	}

	for _, target := range []string{"/", "/keys", "/sessions", "/registers", "/commands", "/commands/2"} {
		rr = serve(t, h, http.MethodGet, target)
		body := strings.ToLower(rr.Body.String())
		for _, bad := range []string{"<script", "<link", "<iframe", "http://", "https://", "javascript:", " src="} {
			if strings.Contains(body, bad) {
				t.Errorf("GET %s contains forbidden asset/script marker %q", target, bad)
			}
		}
	}

	rr = serve(t, h, http.MethodGet, "/does-not-exist")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET /does-not-exist: status %d, want 404", rr.Code)
	}
	requireContains(t, "not found", rr.Body.String(), "Page not found")
	rr = serve(t, h, http.MethodGet, "/commands/")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET /commands/: status %d, want 404", rr.Code)
	}
}

func TestCommandLabels(t *testing.T) {
	cases := map[uint32]string{
		0x120: "TPM2_EvictControl",
		0x15E: "TPM2_Unseal",
		0x161: "TPM2_ContextLoad",
		0x162: "TPM2_ContextSave",
		0x17F: "TPM2_PolicyPCR",
		0x180: "TPM2_PolicyRestart",
		0x18A: "TPM2_TestParms",
	}
	for code, want := range cases {
		if got := recordOperation(inspect.Record{Command: code}); got != want {
			t.Errorf("recordOperation(0x%X) = %q, want %q", code, got, want)
		}
		rec := inspect.Record{Command: code, CommandName: "TPM_CC_0x00000120"}
		if got := recordOperation(rec); got != want {
			t.Errorf("recordOperation(0x%X named unknown) = %q, want %q", code, got, want)
		}
	}
	if got := recordOperation(inspect.Record{Command: 0x199}); got != "TPM_CC_0x00000199" {
		t.Errorf("recordOperation(0x199) = %q, want unknown fallback", got)
	}
}

func TestNilSource(t *testing.T) {
	rr := serve(t, Handler(nil), http.MethodGet, "/")
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET / with nil source: status %d, want 503", rr.Code)
	}
	requireContains(t, "nil source", rr.Body.String(), "View unavailable", "No observation source is configured.")
}

type previewSource struct {
	*staticSource
	captures int
}

func (s *previewSource) Capture(recent int) (inspect.Snapshot, inspect.Page, error) {
	if recent != previewLimit {
		return inspect.Snapshot{}, inspect.Page{}, errors.New("unexpected tail request")
	}
	s.captures++
	return s.snap, inspect.Page{Enabled: true, Stream: s.snap.Observation.Stream, LatestCursor: 40, Records: []inspect.Record{{Cursor: 40, Kind: inspect.RecordCommand, Command: 0x162, CommandName: "TPM2_ContextSave"}}}, nil
}

func TestCoherentPreview(t *testing.T) {
	snap := populatedSnapshot()
	snap.Observation.Stream = "instance"
	snap.Observation.Cursor = 40
	snap.Startup.SavedSessions = []inspect.SavedSession{{Handle: 0x02000003, Lifetime: 90, Sequence: 7}}
	snap.Startup.Sessions = []inspect.Session{{Handle: 0x03000004, Lifetime: 91, Type: inspect.SessionPolicy, CommandCode: 0x15e, HasCPHash: true, SymmetricBits: 128, PCRCounter: 22}}
	src := &previewSource{staticSource: &staticSource{snap: snap}}
	h := Handler(src)
	for _, path := range []string{"/", "/keys", "/sessions"} {
		res := serve(t, h, http.MethodGet, path)
		if res.Code != 200 {
			t.Fatal(path, res.Code)
		}
		if path == "/sessions" {
			requireContains(t, "reservations and assertions", res.Body.String(), "Saved sessions", "sequence 7", "previous lifetime 90", "PCR generation 22", "AES-128 CFB", "Command parameters fixed")
		}
	}
	if src.snapshotCall != 0 || src.traceCall != 0 || src.captures != 3 {
		t.Fatal("preview was assembled from two instants")
	}
}
