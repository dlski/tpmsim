package tpmsimtest_test

import (
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/tpmsimtest"
)

func TestSubtestOwnsDevice(t *testing.T) {
	var device *tpmsim.TPM
	t.Run("uses simulator", func(t *testing.T) {
		device = tpmsimtest.New(t, tpmsim.WithEKAlgs([]tpmsim.EKAlg{tpmsim.EKECCP256}))
		if _, err := device.State(); err != nil {
			t.Fatal(err)
		}
	})
	if device == nil {
		t.Fatal("device not opened")
	}
	if err := device.Reset(); !errors.Is(err, tpmsim.ErrClosed) {
		t.Fatalf("Reset after cleanup: %v", err)
	}
}
