package tpmsim

import (
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

func checkHostTiming(t *testing.T, records []inspect.Record) {
	t.Helper()
	lastFinish := int64(-1)
	for i := range records {
		r := &records[i]
		if !r.HostTiming {
			t.Fatalf("record %d: HostTiming false", r.Cursor)
		}
		if r.HostStartNS < 0 || r.HostDurationNS < 0 {
			t.Fatalf("record %d: negative timing start=%d duration=%d", r.Cursor, r.HostStartNS, r.HostDurationNS)
		}
		if r.HostStartNS >= int64(time.Hour) {
			t.Fatalf("record %d: start %d looks like fake clock time", r.Cursor, r.HostStartNS)
		}
		finish := r.HostStartNS + r.HostDurationNS
		if r.HostStartNS < lastFinish {
			t.Fatalf("record %d: start %d before previous finish %d", r.Cursor, r.HostStartNS, lastFinish)
		}
		lastFinish = finish
		if r.Kind == inspect.RecordLifecycle && r.HostDurationNS != 0 {
			t.Fatalf("lifecycle record %d: duration=%d, want 0", r.Cursor, r.HostDurationNS)
		}
	}
}

func TestTraceHostTimingCursorAndClose(t *testing.T) {
	base := time.Unix(1700000000, 0)
	calls := 0
	clock := func() time.Time {
		calls++
		return base.Add(time.Duration(calls) * time.Hour)
	}
	s, err := NewBuilder().Trace(8).With(WithClock(clock), WithTraceTiming()).Open()
	if err != nil {
		t.Fatal(err)
	}
	tr := s.Transport()
	for i := 0; i < 3; i++ {
		if _, err := tr.Send([]byte{0x80, 0x01}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.TraceAfter(0, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Records) != 1 {
		t.Fatalf("first page records=%d, want 1", len(first.Records))
	}
	if first.Closed {
		t.Fatal("page closed before Close")
	}
	checkHostTiming(t, first.Records)
	if _, err := tr.Send([]byte{0x80, 0x01}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	rest, err := s.TraceAfter(first.Records[0].Cursor, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !rest.Closed || len(rest.Records) != 4 {
		t.Fatalf("rest page closed=%v records=%d, want true/4", rest.Closed, len(rest.Records))
	}
	checkHostTiming(t, rest.Records)
	all, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Records) != 5 {
		t.Fatalf("all records=%d, want 5", len(all.Records))
	}
	checkHostTiming(t, all.Records)
	last := all.Records[len(all.Records)-1]
	if last.Kind != inspect.RecordLifecycle || last.Lifecycle != inspect.LifecycleClose {
		t.Fatalf("last record kind=%q lifecycle=%q, want close", last.Kind, last.Lifecycle)
	}
	if last.HostDurationNS != 0 {
		t.Fatalf("close duration=%d, want 0", last.HostDurationNS)
	}
	if calls == 0 {
		t.Fatal("fake clock was not used")
	}
}

func TestTraceHostTimingRingRetention(t *testing.T) {
	clock := func() time.Time { return time.Unix(42, 0) }
	s, err := NewBuilder().Trace(3).With(WithClock(clock), WithTraceTiming()).Open()
	if err != nil {
		t.Fatal(err)
	}
	tr := s.Transport()
	for i := 0; i < 4; i++ {
		if _, err := tr.Send([]byte{0x80, 0x01}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	page, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !page.Closed || !page.Expired || page.Missed == 0 {
		t.Fatalf("closed=%v expired=%v missed=%d, want closed/expired/missed", page.Closed, page.Expired, page.Missed)
	}
	if len(page.Records) != 3 {
		t.Fatalf("retained records=%d, want 3", len(page.Records))
	}
	checkHostTiming(t, page.Records)
	last := page.Records[len(page.Records)-1]
	if last.Kind != inspect.RecordLifecycle || last.Lifecycle != inspect.LifecycleClose {
		t.Fatalf("last retained kind=%q lifecycle=%q, want close", last.Kind, last.Lifecycle)
	}
	if last.HostDurationNS != 0 {
		t.Fatalf("close duration=%d, want 0", last.HostDurationNS)
	}
}

func TestTraceOmitsHostTimingByDefault(t *testing.T) {
	s, err := NewBuilder().Trace(3).Open()
	if err != nil {
		t.Fatal(err)
	}
	if !s.obs.traceOrigin.IsZero() {
		t.Fatal("ordinary tracing started a host timer")
	}
	if _, err := s.Transport().Send([]byte{0x80, 0x01}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	page, err := s.TraceAfter(0, 0)
	if err != nil || len(page.Records) != 2 {
		t.Fatalf("expected command and close: %+v, %v", page, err)
	}
	for _, r := range page.Records {
		if r.HostTiming || r.HostStartNS != 0 || r.HostDurationNS != 0 {
			t.Fatal("unexpected host timing in ordinary trace")
		}
	}
}
