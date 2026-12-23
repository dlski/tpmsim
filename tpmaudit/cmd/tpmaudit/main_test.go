package main

import (
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
)

func TestDemoEnrollmentLimitsAndLifetimes(t *testing.T) {
	for _, tc := range demoTraceCases() {
		t.Run(tc.name, func(t *testing.T) {
			device, err := openDevice(tc.nvLimit, tc.trace, "enroll")
			if err != nil {
				t.Fatalf("openDevice: %v", err)
			}
			defer device.Close()

			before, err := device.Snapshot()
			if err != nil {
				t.Fatalf("Snapshot before enrollment: %v", err)
			}
			if got := before.Instance.Profile.NVBufferMax; got != tc.nvLimit {
				t.Fatalf("profile NV limit = %d, want %d", got, tc.nvLimit)
			}
			if got := before.Observation.Trace.Enabled; got != tc.trace {
				t.Fatalf("trace enabled = %t, want %t", got, tc.trace)
			}
			if tc.trace && before.Observation.Trace.Capacity != traceCapacity {
				t.Fatalf("trace capacity = %d, want %d", before.Observation.Trace.Capacity, traceCapacity)
			}

			sum, err := enroll(device)
			if err != nil {
				t.Fatalf("enroll: %v", err)
			}
			if !sum.Recovered {
				t.Fatal("credential recovery was not recorded")
			}
			if sum.NVLimit != tc.nvLimit || sum.Trace != tc.trace {
				t.Fatalf("summary profile = {nv:%d trace:%t}, want {nv:%d trace:%t}", sum.NVLimit, sum.Trace, tc.nvLimit, tc.trace)
			}

			cert := device.EKCertificate(tpmsim.EKRSA2048)
			if sum.CertBytes != len(cert) {
				t.Fatalf("summary certificate length = %d, want %d", sum.CertBytes, len(cert))
			}
			wantChunks := (len(cert) + tc.nvLimit - 1) / tc.nvLimit
			if sum.CertChunks != wantChunks {
				t.Fatalf("certificate chunks = %d, want %d", sum.CertChunks, wantChunks)
			}
			if sum.EKLife == 0 || sum.AKLife == 0 || sum.ReusedLife == 0 {
				t.Fatalf("summary lifetimes are incomplete: %+v", sum)
			}
			if sum.ReusedHandle != sum.AKHandle {
				t.Fatalf("replacement handle = %#x, want reused %#x", sum.ReusedHandle, sum.AKHandle)
			}
			if sum.ReusedLife <= sum.AKLife {
				t.Fatalf("replacement lifetime = %d, want greater than old %d", sum.ReusedLife, sum.AKLife)
			}
			if sum.EKHandle == sum.AKHandle || sum.EKLife == sum.AKLife {
				t.Fatalf("EK and old AK identities collide: %+v", sum)
			}

			after, err := device.Snapshot()
			if err != nil {
				t.Fatalf("Snapshot after enrollment: %v", err)
			}
			if len(after.Startup.Objects) != 2 {
				t.Fatalf("loaded objects = %d, want EK and replacement AK", len(after.Startup.Objects))
			}
			ekObj, ok := findObject(after, sum.EKHandle)
			if !ok || ekObj.Lifetime != sum.EKLife {
				t.Fatalf("EK lifetime after reuse = %+v, want %d", ekObj, sum.EKLife)
			}
			reused, ok := findObject(after, sum.ReusedHandle)
			if !ok || reused.Lifetime != sum.ReusedLife {
				t.Fatalf("replacement lifetime after reuse = %+v, want %d", reused, sum.ReusedLife)
			}
			for _, o := range after.Startup.Objects {
				if o.Lifetime == sum.AKLife {
					t.Fatalf("flushed AK lifetime %d is still loaded", sum.AKLife)
				}
			}

			page, err := device.TraceAfter(0, 0)
			if !tc.trace {
				if !errors.Is(err, tpmsim.ErrInspectDisabled) {
					t.Fatalf("TraceAfter with tracing off: err = %v, want ErrInspectDisabled", err)
				}
				if after.Observation.Trace.Enabled || after.Observation.Trace.Capacity != 0 {
					t.Fatalf("tracing off reported %+v", after.Observation.Trace)
				}
				return
			}
			if err != nil {
				t.Fatalf("TraceAfter with tracing on: %v", err)
			}
			checkTraceLifetimes(t, page, sum)
		})
	}
}

type demoTraceCase struct {
	name    string
	nvLimit int
	trace   bool
}

func demoTraceCases() []demoTraceCase {
	return []demoTraceCase{
		{name: "nv1024-trace-off", nvLimit: 1024, trace: false},
		{name: "nv1024-trace-on", nvLimit: 1024, trace: true},
		{name: "nv768-trace-off", nvLimit: 768, trace: false},
		{name: "nv768-trace-on", nvLimit: 768, trace: true},
	}
}

func checkTraceLifetimes(t *testing.T, page inspect.Page, sum demoSummary) {
	t.Helper()
	if page.Closed || page.Expired || page.Missed != 0 {
		t.Fatalf("unexpected trace page state: closed=%t expired=%t missed=%d", page.Closed, page.Expired, page.Missed)
	}
	if page.LatestCursor == 0 || len(page.Records) == 0 {
		t.Fatal("tracing was enabled but no records were retained")
	}

	var oldAllocated, newAllocated, flushed, policySecret, activated bool
	for _, rec := range page.Records {
		switch rec.CommandName {
		case "TPM2_PolicySecret":
			policySecret = true
		case "TPM2_ActivateCredential":
			if rec.RC != 0 {
				t.Fatalf("ActivateCredential trace RC = %#x, want success", rec.RC)
			}
			if len(rec.HandleLifetimes) != 2 || rec.HandleLifetimes[0] != sum.AKLife || rec.HandleLifetimes[1] != sum.EKLife {
				t.Fatalf("activation should refer to original AK and EK, got %v", rec.HandleLifetimes)
			}
			activated = true
		}
		for _, e := range rec.Effects {
			switch e.Kind {
			case inspect.EffectAllocated:
				if e.Handle == sum.AKHandle && e.Lifetime == sum.AKLife {
					oldAllocated = true
				}
				if e.Handle == sum.ReusedHandle && e.Lifetime == sum.ReusedLife {
					newAllocated = true
				}
			case inspect.EffectFlushed:
				if e.Handle == sum.AKHandle && e.Lifetime == sum.AKLife {
					flushed = true
				}
			}
		}
	}
	if !oldAllocated {
		t.Fatalf("old AK lifetime %d allocation is missing from the trace", sum.AKLife)
	}
	if !flushed {
		t.Fatalf("old AK lifetime %d flush is missing from the trace", sum.AKLife)
	}
	if !newAllocated {
		t.Fatalf("reused handle lifetime %d allocation is missing from the trace", sum.ReusedLife)
	}
	if sum.AKLife == sum.ReusedLife {
		t.Fatalf("old and reused handle lifetimes both equal %d", sum.AKLife)
	}
	if !policySecret || !activated {
		t.Fatalf("trace lacks policy or activation command: policy=%t activate=%t", policySecret, activated)
	}
}
