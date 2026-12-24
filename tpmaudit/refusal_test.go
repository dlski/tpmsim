package tpmaudit

import (
	"strings"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

func TestRCLabelFormatsSelectorsAndUnknowns(t *testing.T) {
	for _, tc := range []struct {
		rc   uint32
		want string
	}{
		{0x000, "TPM_RC_SUCCESS"},
		{0x01E, "TPM_RC_BAD_TAG"},
		{0x084, "TPM_RC_VALUE"},
		{0x08B | 0x100, "TPM_RC_HANDLE · handle 1"},
		{0x084 | 0x40 | 0x200, "TPM_RC_VALUE · parameter 2"},
		{0x084 | 0x40 | 0x800, "TPM_RC_VALUE · parameter 8"},
		{0x08E | 0x800 | 0x100, "TPM_RC_AUTH_FAIL · session 1"},
		{0x08E | 0x800 | 0x200, "TPM_RC_AUTH_FAIL · session 2"},
		{0x910, "TPM_RC_REFERENCE_H0"},
		{0x916, "TPM_RC_REFERENCE_H6"},
		{0x917, "TPM_RC_0x917"},
		{0x918, "TPM_RC_REFERENCE_S0"},
		{0x91E, "TPM_RC_REFERENCE_S6"},
		{0x91F, "TPM_RC_0x91F"},
		{0x920, "TPM_RC_NV_RATE"},
		{0x921, "TPM_RC_LOCKOUT"},
		{0x0C4, "TPM_RC_0x0C4"},
		{0x92F, "TPM_RC_0x92F"},
		{0x100084, "TPM_RC_0x100084"},
	} {
		if got := rcLabel(tc.rc); got != tc.want {
			t.Errorf("rcLabel(0x%X) = %q, want %q", tc.rc, got, tc.want)
		}
	}
	if d := decodeRC(0x920); !d.known || d.selector.kind != "" {
		t.Fatalf("0x920 decoded as %+v", d)
	}
	if d := decodeRC(0x1C4); d.base != 0x084 || d.selector.kind != "parameter" || d.selector.pos != 1 {
		t.Fatalf("0x1C4 decoded as %+v", d)
	}
	if d := decodeRC(0x98E); d.base != 0x08E || d.selector.kind != "session" || d.selector.pos != 1 {
		t.Fatalf("0x98E decoded as %+v", d)
	}
	if d := decodeRC(0x0C4); d.known {
		t.Fatalf("malformed parameter selector accepted: %+v", d)
	}
}

func TestRefusalReasonGuidanceAndEffects(t *testing.T) {
	effect := "The trace recorded state changes. Check the effects before retrying."
	for _, tc := range []struct {
		name    string
		rc      uint32
		changed bool
		want    []string
		not     []string
	}{
		{"auth fail session", 0x08E | 0x800 | 0x100, false, []string{"session 1", "credential", "lockout"}, []string{effect}},
		{"auth fail effects", 0x08E | 0x800 | 0x100, true, []string{"session 1", effect}, nil},
		{"bad auth no DA", 0x0A2 | 0x800 | 0x100, false, []string{"without dictionary-attack", "session 1"}, []string{"count toward lockout"}},
		{"policy fail", 0x09D | 0x800 | 0x200, false, []string{"session 2", "digest"}, nil},
		{"policy command code", 0x0A4 | 0x800 | 0x100, false, []string{"session 1", "command code"}, nil},
		{"lockout", 0x921, false, []string{"Dictionary-attack lockout", "recovery"}, nil},
		{"pcr changed", 0x128, false, []string{"PCR", "re-evaluate"}, nil},
		{"nv locked", 0x148, false, []string{"read or write lock"}, nil},
		{"nv range", 0x146, false, []string{"NV data range", "size or counter limit"}, nil},
		{"nv auth", 0x149, false, []string{"permission", "NV operation"}, nil},
		{"nv rate warning", 0x920, false, []string{"rate-limited"}, nil},
		{"size parameter", 0x095 | 0x40 | 0x200, false, []string{"Parameter 2", "size"}, nil},
		{"invalid handle", 0x08B | 0x100, false, []string{"Handle 1", "not loaded"}, nil},
		{"reference handle position", 0x911, false, []string{"Handle 2 is not loaded"}, []string{"Handle 1"}},
		{"reference session position", 0x918, false, []string{"Authorization session 1 is not loaded"}, []string{"session 0"}},
		{"value handle", 0x084 | 0x100, false, []string{"Handle 1", "not valid"}, nil},
		{"attributes parameter", 0x082 | 0x40 | 0x200, false, []string{"Parameter 2", "attributes"}, nil},
		{"physical presence", 0x990, false, []string{"session 1", "physical presence"}, nil},
		{"unknown quiet", 0x92F, false, nil, []string{"TPM_RC", "Handle", "NV", "policy", effect}},
		{"unknown effects", 0x92F, true, []string{effect}, []string{"Handle", "NV", "policy"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := refusalReason(0, tc.rc, tc.changed)
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("reason %q missing %q", got, want)
				}
			}
			for _, not := range tc.not {
				if strings.Contains(got, not) {
					t.Errorf("reason %q unexpectedly contains %q", got, not)
				}
			}
		})
	}
}

func TestRefusalProjectionAndViewers(t *testing.T) {
	r := inspect.Record{Cursor: 9, Command: 0x137, CommandName: "TPM2_NV_Write", RC: 0x148, Effects: []inspect.Effect{{Kind: inspect.EffectNVWriteLocked, NVIndex: 0x01500001}}}
	ev := projectEvent(r)
	if ev.Result != "TPM_RC_NV_LOCKED" || ev.RC != "0x00000148" || !ev.Failed || !strings.Contains(ev.Reason, "locked") || !strings.Contains(ev.Reason, "recorded state changes") {
		t.Fatalf("projected event %+v", ev)
	}
	sv := describeEvent(inspect.Record{Cursor: 10, RC: 0x08E | 0x800 | 0x100, Effects: []inspect.Effect{{Kind: inspect.EffectPolicyDigest}}}, "open")
	if sv.Result != "TPM_RC_AUTH_FAIL · session 1" || !strings.Contains(sv.Reason, "session 1") || !strings.Contains(sv.Reason, "recorded state changes") {
		t.Fatalf("supervisor event %+v", sv)
	}
	row := buildCommandRow(inspect.Record{Cursor: 11, RC: 0x1C4})
	if row.RCLabel != "TPM_RC_VALUE · parameter 1" || row.RC != "0x1C4" {
		t.Fatalf("command row label %q raw %q", row.RCLabel, row.RC)
	}
	detail := buildDetail(inspect.Record{Cursor: 11, RC: 0x1C4})
	if detail.Record.RCLabel != "TPM_RC_VALUE · parameter 1" || detail.Record.RC != "0x1C4" {
		t.Fatalf("detail label %q raw %q", detail.Record.RCLabel, detail.Record.RC)
	}
}
