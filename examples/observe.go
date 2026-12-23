// Run from the repository root with "make example".
// The client only sees the transport. Its host can correlate a TPM command
// with the public state observed at the same command boundary.
package main

import (
	"fmt"
	"log"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func main() {
	if err := observe(); err != nil {
		log.Fatal(err)
	}
}

func observe() error {
	profile := tpmsim.DefaultProfile().WithPlatformCommands()
	device, err := tpmsim.NewBuilder().Profile(profile).Trace(8).Open()
	if err != nil {
		return err
	}
	defer device.Close()

	tr := device.Transport()
	key, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
	if err != nil {
		return err
	}
	if err := report(device); err != nil {
		return err
	}
	if _, err := (tpm2.FlushContext{FlushHandle: key.ObjectHandle}).Execute(tr); err != nil {
		return err
	}
	return report(device)
}

func report(device *tpmsim.TPM) error {
	snapshot, history, err := device.Capture(1)
	if err != nil {
		return err
	}
	if len(history.Records) != 1 || history.Records[0].Cursor != snapshot.Observation.Cursor {
		return fmt.Errorf("snapshot and command history disagree")
	}
	fmt.Printf("%d  %-20s  loaded objects = %d\n", snapshot.Observation.Cursor, history.Records[0].CommandName, len(snapshot.Startup.Objects))
	return nil
}
