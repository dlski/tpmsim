package conformance_test

import (
	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"testing"
)

func TestCommandDiscovery(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile tpmsim.Profile
		count   int
	}{
		{"default", tpmsim.DefaultProfile(), 24},
		{"platform", tpmsim.DefaultProfile().WithNVBufferMax(128).WithPlatformCommands(), 98},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openBasicProfile(t, tc.profile)
			tr := s.Transport()
			page := func(start, count uint32) ([]tpm2.TPMACC, bool) {
				t.Helper()
				rsp, err := (tpm2.GetCapability{Capability: tpm2.TPMCapCommands, Property: start, PropertyCount: count}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				list, err := rsp.CapabilityData.Data.Command()
				if err != nil {
					t.Fatal(err)
				}
				return list.CommandAttributes, rsp.MoreData
			}
			all, more := page(0, ^uint32(0))
			if len(all) != tc.count || more {
				t.Fatalf("inventory count %d more %v", len(all), more)
			}
			if empty, more := page(0, 0); len(empty) != 0 || !more {
				t.Fatalf("zero-count page = %v, more %v", empty, more)
			}
			var start uint32
			for i, attr := range all {
				single, more := page(start, 1)
				if len(single) != 1 || single[0] != attr || more != (i+1 < tc.count) || uint32(attr.CommandIndex) < start {
					t.Fatalf("page %d at %x = %v, more %t", i, start, single, more)
				}
				start = uint32(attr.CommandIndex) + 1
			}
			if end, more := page(start, 1); len(end) != 0 || more {
				t.Fatalf("past end = %v, more %v", end, more)
			}
			props, err := (tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTTotalCommands), PropertyCount: 3}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			data, err := props.CapabilityData.Data.TPMProperties()
			if err != nil || len(data.TPMProperty) != 3 {
				t.Fatalf("properties: %v %v", data, err)
			}
			for i, n := range []int{tc.count, tc.count, 0} {
				if got := data.TPMProperty[i]; got.Property != tpm2.TPMPTTotalCommands+tpm2.TPMPT(i) || got.Value != uint32(n) {
					t.Fatalf("command property %v, want %d", got, n)
				}
			}
		})
	}
}

func TestPlatformCurveDiscovery(t *testing.T) {
	s := openBasicPlatform(t)
	rsp, err := (tpm2.GetCapability{Capability: tpm2.TPMCapECCCurves, Property: uint32(tpm2.TPMECCNistP384), PropertyCount: 1}).Execute(s.Transport())
	if err != nil {
		t.Fatal(err)
	}
	curves, err := rsp.CapabilityData.Data.ECCCurves()
	if err != nil || len(curves.ECCCurves) != 1 || curves.ECCCurves[0] != tpm2.TPMECCNistP384 || !rsp.MoreData {
		t.Fatalf("curves %v more %t err %v", curves, rsp.MoreData, err)
	}
}
