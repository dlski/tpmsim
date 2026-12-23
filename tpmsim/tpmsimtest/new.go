// Package tpmsimtest opens simulators with cleanup owned by a Go test.
package tpmsimtest

import (
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
)

// New opens an enrollment device and closes it when the test ends.
// Use tpmsim.Open or a Builder for explicit error handling and lifecycle control.
func New(t testing.TB, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	s, err := tpmsim.Open(opts...)
	if err != nil {
		t.Fatalf("tpmsim: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("close simulated TPM: %v", err)
		}
	})
	return s
}
