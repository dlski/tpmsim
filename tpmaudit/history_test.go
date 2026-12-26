package tpmaudit

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/dlski/tpmsim/tpmsim/policy"
	"github.com/google/go-tpm/tpm2"
)

func TestHistoryOlderRefusal(t *testing.T) {
	device, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).Trace(1000).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	tr := device.Transport()
	for cursor := 1; cursor <= 1000; cursor++ {
		if cursor == 410 {
			if _, err := (tpm2.PCRReset{PCRHandle: tpm2.TPMHandle(20)}).Execute(tr); !errors.Is(err, tpm2.TPMRCLocality) {
				t.Fatalf("PCR 20 reset: %v", err)
			}
			continue
		}
		if _, err := (tpm2.ReadClock{}).Execute(tr); err != nil {
			t.Fatal(err)
		}
	}
	h := Handler(device)
	c := readView(t, h, 200)
	if c.Oldest != "1" || c.Cursor != "1000" || len(c.Events) != 200 || c.Events[0].Cursor != "801" {
		t.Fatal("incorrect capture bounds")
	}
	get := func(first, last string) []auditEvent {
		t.Helper()
		path := "/audit/history?stream=" + url.QueryEscape(c.Stream) + "&first=" + first + "&last=" + last
		res := serve(t, h, "GET", path)
		if res.Code != 200 {
			t.Fatal(res.Code, res.Body.String())
		}
		head := serve(t, h, "HEAD", path)
		if head.Body.Len() != 0 || head.Header().Get("Content-Length") != res.Header().Get("Content-Length") {
			t.Fatal("HEAD history differs")
		}
		var page auditHistory
		if err := json.Unmarshal(res.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		return page.Events
	}
	page := get("401", "600")
	if len(page) != 200 || page[0].Cursor != "401" || page[199].Cursor != "600" {
		t.Fatal("wrong history page")
	}
	one := get("410", "410")
	if len(one) != 1 || !one[0].Failed || one[0].Cursor != "410" || one[0].Name != "TPM2_PCR_Reset" || one[0].RC != "0x00000907" || one[0].RC != page[9].RC {
		t.Fatalf("wrong refusal %+v", one)
	}
	if after := readView(t, h, 200); after.Cursor != c.Cursor || after.Stream != c.Stream {
		t.Fatal("reading history changed the observation")
	}
	if _, err := (tpm2.ReadClock{}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	expired := serve(t, h, "GET", "/audit/history?stream="+url.QueryEscape(c.Stream)+"&first=1&last=200")
	var result auditHistory
	if err := json.Unmarshal(expired.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if expired.Code != http.StatusGone || result.Oldest != "2" || len(result.Events) != 0 {
		t.Fatalf("expired page: status %d, oldest %q, events %d", expired.Code, result.Oldest, len(result.Events))
	}
	surviving := get(result.Oldest, "200")
	if len(surviving) != 199 || surviving[148].Cursor != "150" || surviving[198].Cursor != "200" {
		t.Fatal("retry shifted the original history window")
	}
}

func TestHistoryBoundaries(t *testing.T) {
	src := &staticSource{snap: emptySnapshot(), records: populatedRecords()}
	src.snap.Observation.Stream = "open"
	h := Handler(src)
	for _, q := range []string{"", "first=1&last=1", "stream=open&first=0&last=1", "stream=open&first=9&last=8", "stream=open&first=1&last=201", "stream=open&first=1&last=18446744073709551616"} {
		if got := serve(t, h, "GET", "/audit/history?"+q); got.Code != 400 {
			t.Errorf("%s = %d", q, got.Code)
		}
	}
	if src.traceCall != 0 || src.snapshotCall != 0 {
		t.Fatal("invalid range reached the source")
	}
	const path = "/audit/history?stream=open&first=1&last=3"
	check := func(code int) {
		t.Helper()
		rr := serve(t, h, "GET", path)
		if rr.Code != code {
			t.Fatalf("status %d want %d", rr.Code, code)
		}
		requireNotContains(t, "rejected history", rr.Body.String(), "private-error", "TPM2_", "Cursor")
	}
	src.snap.Observation.Stream = "reopened"
	check(http.StatusConflict)
	src.snap.Observation.Stream = "open"
	src.oldest = 2
	check(http.StatusGone)
	src.oldest = 1
	src.records[1].Cursor = 3
	check(http.StatusUnprocessableEntity)
	src.traceErr = errors.New("private-error")
	check(500)
	src.traceErr = inspect.ErrDisabled
	check(http.StatusGone)
}

func TestPCRTraceIdentityAndPolicy(t *testing.T) {
	d, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPCRAuthGroup(16, 23)).WithPolicyExtensions().Trace(16).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	for _, index := range []int{0, 7} {
		extend := tpm2.PCRExtend{PCRHandle: tpm2.TPMHandle(index), Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: make([]byte, 32)}}}}
		if _, err := extend.Execute(tr); err != nil {
			t.Fatal(err)
		}
	}
	secret := []byte("example-credential")
	if err := policy.SetPCRAuthValue(tr, 16, nil, secret); err != nil {
		t.Fatal(err)
	}
	if err := policy.SetPCRAuthPolicy(tr, nil, 16, tpm2.TPMAlgSHA256, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.PCRReset{PCRHandle: tpm2.TPMHandle(23)}).Execute(tr); !errors.Is(err, tpm2.TPMRCAuthType) {
		t.Fatal(err)
	}
	if _, err := (tpm2.ReadClock{}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	h := Handler(d)
	c := readView(t, h, 200)
	if len(c.Events) != 6 {
		t.Fatal(len(c.Events))
	}
	for i, want := range [][]int{{0}, {7}, {16}, nil, {23}, nil} {
		if !slices.Equal(c.Events[i].PCRs, want) {
			t.Errorf("event %d: PCRs %v", i+1, c.Events[i].PCRs)
		}
	}
	if c.Events[4].RC != "0x00000124" || !c.Events[4].PCRAuthFailure || c.Events[5].Failed || len(c.Events[1].Values) != 1 || len(c.Events[4].Refs) != 0 {
		t.Fatal("incorrect PCR evidence")
	}
	if !slices.Equal(c.Events[0].HandleRefs, []uint32{0, uint32(tpm2.TPMRSPW)}) || len(c.Events[5].HandleRefs) != 0 {
		t.Fatal("PCR 0 and a command without handles must remain distinct")
	}
	requireContains(t, "extend", c.Events[1].Values[0][0], "PCR extended")
	requireContains(t, "refusal", c.Events[4].Reason, "PCR authorization group")
	device := c.Items[0]
	if !slices.Equal(device.PCRGroup, []int{16, 23}) || device.Policy == nil || len(device.Policy.Digest) != 64 {
		t.Fatal("missing PCR policy")
	}
	for _, path := range []string{"/audit/capture", historyPath(c)} {
		requireRedacted(t, path, serve(t, h, "GET", path).Body.Bytes(), secret)
	}
}

func TestPCRResetEffects(t *testing.T) {
	d, err := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).Trace(4).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := (tpm2.PCRReset{PCRHandle: tpm2.TPMHandle(16)}).Execute(d.Transport()); err != nil {
		t.Fatal(err)
	}
	c := readView(t, Handler(d), http.StatusOK)
	if len(c.Events) != 1 || len(c.Events[0].Effects) == 0 {
		t.Fatal("missing reset effects")
	}
	reset := c.Events[0]
	if !slices.Equal(reset.HandleRefs, []uint32{16, uint32(tpm2.TPMRSPW)}) || len(reset.Values) != len(reset.Effects) {
		t.Fatalf("reset evidence: %+v", reset)
	}
	for i, effect := range reset.Effects {
		requireContains(t, "reset", effect, "PCR reset", "PCR 16")
		if reset.Values[i][0] != effect {
			t.Fatalf("reset value names a different effect: %q", reset.Values[i][0])
		}
	}
}

func TestPolicyComparison(t *testing.T) {
	snap := emptySnapshot()
	digest := []byte{1, 2, 3}
	snap.Startup.Sessions = []inspect.Session{
		{Lifetime: 1, Type: inspect.SessionPolicy, PolicyDigest: digest},
		{Lifetime: 2, Type: inspect.SessionTrial, PolicyDigest: []byte{3, 2, 1}},
		{Lifetime: 3, Type: inspect.SessionHMAC},
	}
	snap.Persistent.PCRPolicy = digest
	snap.Persistent.Objects = []inspect.Object{{Lifetime: 4, Public: inspect.Public{AuthPolicy: digest}}}
	snap.Persistent.EKs = []inspect.EK{{Public: inspect.Public{AuthPolicy: digest}}}
	snap.Persistent.NV = []inspect.NV{{Index: 0x01500001, AuthPolicy: digest}}
	count := 0
	for _, item := range projectItems(snap) {
		if item.Kind == "session" {
			if item.Policy != nil {
				t.Fatal("session treated as a policy target")
			}
			continue
		}
		count++
		want := []policyResult{{ID: "L1", Equal: true}, {ID: "L2", Trial: true}}
		if item.Policy == nil || !slices.Equal(item.Policy.Sessions, want) {
			t.Fatalf("comparison for %s: %+v", item.Title, item.Policy)
		}
	}
	if count != 4 || comparePolicy(nil, snap.Startup.Sessions) != nil {
		t.Fatal("unexpected policy targets")
	}
}
