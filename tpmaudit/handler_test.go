package tpmaudit

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		Stream: s.snap.Observation.Stream, Enabled: true,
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

func historyPath(c auditCapture) string {
	return "/audit/history?stream=" + url.QueryEscape(c.Stream) + "&first=" + c.Events[0].Cursor + "&last=" + c.Cursor
}

func TestSingleViewer(t *testing.T) {
	src := &staticSource{snap: emptySnapshot()}
	h := Handler(src)
	for _, method := range []string{"GET", "HEAD"} {
		root := serve(t, h, method, "/")
		if root.Code != http.StatusFound || root.Header().Get("Location") != "/audit" {
			t.Fatalf("root %s: %v", method, root)
		}
		for _, path := range []string{"/keys", "/supervisor", "/registers", "/sessions", "/commands", "/commands?detail=2", "/commands/2", "/audit/index.html", "/audit/../go.mod"} {
			if got := serve(t, h, method, path).Code; got != 404 {
				t.Errorf("%s %s returned %d", method, path, got)
			}
		}
	}
	for _, path := range []string{"/", "/audit", "/audit/capture", "/audit/history"} {
		rr := serve(t, h, "POST", path)
		if rr.Code != 405 || rr.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("POST %s = %d", path, rr.Code)
		}
	}
	if src.snapshotCall+src.traceCall != 0 {
		t.Fatal("route lookup read the simulator")
	}
}

func TestReadOnlyBoundaries(t *testing.T) {
	snap := emptySnapshot()
	snap.Observation.Stream = "open"
	src := &staticSource{snap: snap}
	h := Handler(src)
	if c := readView(t, h, 200); len(c.Events) != 0 || !strings.Contains(c.Notice, "No events") {
		t.Fatal(c.Notice)
	}
	src.snap.Instance.Closed = true
	src.snap.Observation.Trace.Enabled = false
	calls := src.traceCall
	if c := readView(t, h, 200); !c.Closed || c.Tracing || src.traceCall != calls {
		t.Fatal("disabled trace was read")
	}
	src.snap.Observation.Trace.Enabled = true
	src.traceErr = errors.New("private-error")
	if c := readView(t, h, 200); len(c.Events) > 0 || len(c.Items) == 0 {
		t.Fatal("trace error lost current state")
	}
	src.snap.Persistent.Vendor.Model = "<script>test</script>"
	raw := serve(t, h, "GET", "/audit/capture")
	requireNotContains(t, "capture", raw.Body.String(), "<script>", "private-error")
	head := serve(t, h, "HEAD", "/audit/capture")
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != raw.Header().Get("Content-Length") {
		t.Fatal("HEAD capture differs")
	}
}
