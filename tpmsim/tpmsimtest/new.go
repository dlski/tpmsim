// Package tpmsimtest helps Go tests open devices, provision vendor trust,
// reuse persistent state and measure boot events through a TPM transport.
package tpmsimtest

import (
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
)

// New opens an enrollment device and closes it when the test ends.
// Use tpmsim.Open or a Builder for explicit error handling and lifecycle control.
func New(t testing.TB, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	return open(t, tpmsim.DefaultProfile(), opts...)
}

// NewPlatform adds platform commands such as EvictControl and ReadClock.
// Like New, it closes the device at test cleanup.
func NewPlatform(t testing.TB, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	return open(t, tpmsim.DefaultProfile().WithPlatformCommands(), opts...)
}

func open(t testing.TB, profile tpmsim.Profile, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	s, err := tpmsim.NewBuilder().Profile(profile).With(opts...).Open()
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
