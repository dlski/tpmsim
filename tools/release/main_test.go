package main

import (
	"fmt"
	"testing"
)

func TestReleaseManifest(t *testing.T) {
	for _, tc := range []struct {
		dir, extra string
		accept     bool
	}{
		{"tpmsim", "", true},
		{"tpmsim", `,"Replace":[{}]`, false},
		{"tpmsim", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmaudit","Version":"v0.1.0"}]`, false},
		{"tpmaudit", "", false},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.0.0"}]`, false},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.1.0"}]`, true},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.2.0-rc.1"}]`, true},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.1.1-0.20261223011220-0123456789ab"}]`, false},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.0.0-20261223011220-0123456789ab"}]`, false},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.1.0","Indirect":true}]`, false},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.1.0"}],"Exclude":[{}]`, false},
		{"tpmaudit", `,"Require":[{"Path":"github.com/dlski/tpmsim/tpmsim","Version":"v0.1.0"}],"Replace":[{}]`, false},
	} {
		data := fmt.Sprintf(`{"Module":{"Path":%q}%s}`, repo+tc.dir, tc.extra)
		if err := check(tc.dir, []byte(data)); (err == nil) != tc.accept {
			t.Errorf("%s: expected acceptance %t, got %v", data, tc.accept, err)
		}
	}
}
