package tpmsim_test

import (
	"fmt"
	"log"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func ExampleOpen() {
	device, err := tpmsim.Open()
	if err != nil {
		log.Fatal(err)
	}
	defer device.Close()

	// Read the first PCR in the SHA-256 bank through a normal go-tpm transport.
	result, err := (tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{
		PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{1, 0, 0}}},
	}}).Execute(device.Transport())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(len(result.PCRValues.Digests[0].Buffer))
	// Output: 32
}

func ExampleBuilder_Trace() {
	profile := tpmsim.DefaultProfile().WithPlatformCommands()
	device, err := tpmsim.NewBuilder().Profile(profile).Trace(16).Open()
	if err != nil {
		log.Fatal(err)
	}
	defer device.Close()

	if _, err := (tpm2.ReadClock{}).Execute(device.Transport()); err != nil {
		log.Fatal(err)
	}
	_, history, err := device.Capture(1)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(history.Records[0].CommandName)
	// Output: TPM2_ReadClock
}
