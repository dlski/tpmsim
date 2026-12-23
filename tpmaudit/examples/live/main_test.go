package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
)

func TestCompletedCapture(t *testing.T) {
	device, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).Trace(32).With(tpmsim.WithTraceTiming()).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	if err := runFlows(device.Transport()); err != nil {
		t.Fatal(err)
	}
	if err := device.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot, page, err := device.Capture(32)
	if err != nil {
		t.Fatal(err)
	}
	if !snapshot.Instance.Closed || !page.Closed || len(snapshot.Startup.Objects) != 2 || len(snapshot.Startup.Sessions) != 0 {
		t.Fatal("expected a frozen snapshot with both keys and no open session")
	}
	want := []string{"TPM2_PCR_Extend", "TPM2_PCR_Read", "TPM2_CreatePrimary", "TPM2_CreatePrimary", "TPM2_StartAuthSession", "TPM2_PolicySecret", "TPM2_ActivateCredential", "TPM2_Quote", "close"}
	if len(page.Records) != len(want) {
		t.Fatalf("got %d records, want %d", len(page.Records), len(want))
	}
	for i, r := range page.Records {
		if r.CommandName != want[i] || r.RC != 0 || !r.HostTiming {
			t.Errorf("record %d: %s (%#x), want %s with timing", i, r.CommandName, r.RC, want[i])
		}
	}
}

func TestCancellationDuringWait(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := pacedClient{ctx: ctx, interval: time.Hour}
	if _, err := client.Send(nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("Send = %v", err)
	}
}
