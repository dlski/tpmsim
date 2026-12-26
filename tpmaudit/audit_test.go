package tpmaudit

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
)

func TestAuditRoutes(t *testing.T) {
	src := &staticSource{snap: emptySnapshot()}
	h := Handler(src)
	// Exercise every embedded module and stylesheet through the real routes.
	assets := map[string]string{
		"/audit": "text/html", "/audit/": "text/html", "/audit/dm-sans.woff2": "font/woff2",
	}
	files, err := auditFiles.ReadDir("auditui")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		switch {
		case strings.HasSuffix(file.Name(), ".css"):
			assets["/audit/"+file.Name()] = "text/css"
		case strings.HasSuffix(file.Name(), ".js"):
			assets["/audit/"+file.Name()] = "text/javascript"
		}
	}
	for path, mime := range assets {
		rr := serve(t, h, "GET", path)
		if rr.Code != 200 || !strings.HasPrefix(rr.Header().Get("Content-Type"), mime) || rr.Body.Len() == 0 {
			t.Fatalf("%s: status %d, type %s, length %d", path, rr.Code, rr.Header().Get("Content-Type"), rr.Body.Len())
		}
		requireContains(t, path, rr.Header().Get("Content-Security-Policy"), "script-src 'self'", "connect-src 'self'", "frame-ancestors 'none'")
		head := serve(t, h, "HEAD", path)
		if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != rr.Header().Get("Content-Length") {
			t.Errorf("HEAD %s differs", path)
		}
	}
	if serve(t, h, "POST", "/audit/capture").Code != 405 || serve(t, h, "GET", "/audit/private").Code != 404 {
		t.Fatal("unexpected method or asset accepted")
	}
	if src.snapshotCall+src.traceCall != 0 {
		t.Fatal("static assets or rejected paths read source")
	}
}

func readView(t *testing.T, h http.Handler, status int) auditCapture {
	t.Helper()
	rr := serve(t, h, "GET", "/audit/capture")
	if rr.Code != status || rr.Header().Get("Cache-Control") != "no-store" || rr.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("capture status %d, headers %v", rr.Code, rr.Header())
	}
	requireNotContains(t, "capture", rr.Body.String(), "SECRET_RAW", "U0VDUkVUX1JBV", "private-error", "\"Raw\"")
	var c auditCapture
	if err := json.Unmarshal(rr.Body.Bytes(), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuditOneBoundary(t *testing.T) {
	s := populatedSnapshot()
	s.Observation.Stream = "boot"
	s.Observation.Cursor = 40
	s.Observation.Trace.LatestCursor = 40
	src := &previewSource{staticSource: &staticSource{snap: s}}
	c := readView(t, Handler(src), 200)
	if src.captures != 1 || src.snapshotCall+src.traceCall != 0 || !c.Atomic || c.Cursor != "40" || len(c.Events) != 1 || len(c.Items) < 3 {
		t.Fatalf("expected one capture, got %d events, %d items", len(c.Events), len(c.Items))
	}
	if c.Events[0].StartNS != nil || c.Events[0].DurationNS != nil {
		t.Fatal("missing host timing became a measurement")
	}
}

func TestAuditEvidence(t *testing.T) {
	r := inspect.Record{Cursor: 1<<60 + 3, HostTiming: true, Handles: []uint32{0x80000001, 0x80000001, 0x01500001},
		HandleLifetimes: []uint64{7, 0, 0}, Sessions: []inspect.SessionRef{{Lifetime: 7}, {Lifetime: 0}},
		Effects: []inspect.Effect{{Kind: inspect.EffectPCR, Bank: 11, PCRIndex: 7}}, RC: 0x148, Truncated: true}
	e := projectEvent(r)
	if e.Cursor != "1152921504606846979" || e.StartNS == nil || *e.StartNS != 0 || e.DurationNS == nil || *e.DurationNS != 0 || !e.Failed || !e.Truncated || e.Reason == "" {
		t.Fatalf("bad event %+v", e)
	}
	if !slices.Equal(e.Refs, []string{"L7", "N0x01500001", "P11-7"}) {
		t.Fatalf("references %v", e.Refs)
	}
	next := projObjectItem(inspect.Object{Handle: 0x80000001, Lifetime: 8}, false)
	if slices.Contains(e.Refs, next.ID) {
		t.Fatal("linked a reused handle to a different lifetime")
	}
}

func TestHandleSearchEvidence(t *testing.T) {
	r := inspect.Record{
		Handles:  []uint32{0x40000001, 0x03000000},
		Sessions: []inspect.SessionRef{{Handle: 0x03000000}, {Handle: 0x02000000}},
		Effects: []inspect.Effect{
			{Kind: inspect.EffectAllocated, Handle: 0x80000000, Lifetime: 9},
			{Kind: inspect.EffectNVDefined, NVIndex: 0x01500001},
		},
	}
	event := projectEvent(r)
	want := []uint32{0x40000001, 0x03000000, 0x02000000, 0x80000000, 0x01500001}
	if !slices.Equal(event.HandleRefs, want) || !slices.Equal(event.Refs, []string{"L9", "N0x01500001"}) {
		t.Fatalf("numeric handles %x, state links %v", event.HandleRefs, event.Refs)
	}
	flushed := projectEvent(inspect.Record{Effects: []inspect.Effect{
		{Kind: inspect.EffectFlushed, Handle: 0x80000000, Lifetime: 9},
	}})
	if !slices.Equal(flushed.HandleRefs, []uint32{0x80000000}) || len(flushed.Handles) != 0 {
		t.Fatal("flush effect must be searchable without inventing a request handle")
	}
}

func TestAuditTraceContinuity(t *testing.T) {
	s := populatedSnapshot()
	s.Observation.Stream = "boot"
	page := inspect.Page{Stream: "boot", Enabled: true, OldestCursor: 1, LatestCursor: 8, Records: populatedRecords()}
	src := &staticSource{snap: s, traceFn: func(uint64, int) (inspect.Page, error) { return page, nil }}
	h := Handler(src)
	check := func(want int, notice string) {
		t.Helper()
		c := readView(t, h, 200)
		if len(c.Events) != want || len(c.Items) == 0 || c.Atomic || !strings.Contains(c.Notice, notice) {
			t.Fatalf("got %d events, notice %q", len(c.Events), c.Notice)
		}
	}
	check(8, "")
	page.Stream = "reopened"
	check(0, "could not be matched")
	page.Stream = "boot"
	page.LatestCursor = 7
	check(0, "could not be matched")
	page.LatestCursor = 8
	page.Records[2].Cursor = 4
	check(0, "gap")
	page.Records = page.Records[4:]
	page.OldestCursor = 5
	check(4, "expired")
	page.OldestCursor = 1
	check(4, "newest 4")
	src.snap.Observation.Trace.Enabled = false
	check(0, "disabled")
	src.snapErr = inspect.ErrDisabled
	if c := readView(t, h, 200); len(c.Items) != 0 || !strings.Contains(c.Notice, "disabled") {
		t.Fatal("inspection disabled")
	}
	src.snapErr = errors.New("private-error")
	readView(t, h, 500)
	readView(t, Handler(nil), 503)
}

func TestStateResourceIdentities(t *testing.T) {
	s := populatedSnapshot()
	s.Startup.Objects[0].External = true
	s.Startup.SavedSessions = []inspect.SavedSession{{Handle: 0x03000003, Lifetime: 11}}
	items := make(map[string]auditItem)
	for _, item := range projectItems(s) {
		items[item.ID] = item
	}
	for id, kind := range map[string]string{
		"device": "device", "L3": "object", "EK1": "object", "L2": "session",
		"L11": "session", "N0x01C0000A": "nv", "P11-0": "pcr",
	} {
		if items[id].Kind != kind {
			t.Errorf("%s kind = %q, want %q", id, items[id].Kind, kind)
		}
	}
	key := items["L3"]
	if key.Handle != 0x80000000 || !key.External || key.Manufactured || key.Scheme != "ECDSA / SHA-256" {
		t.Errorf("unexpected key identity: %+v", key)
	}
	if items["L2"].Handle != 0x03000000 || items["L11"].Handle != 0x03000003 || items["N0x01C0000A"].Handle != 0x01C0000A {
		t.Error("missing session or NV address")
	}
	if !items["EK1"].Manufactured || items["EK1"].Handle != 0 {
		t.Error("manufactured EK treated as a loaded key")
	}
	if pcr := items["P11-0"].PCR; pcr == nil || !strings.EqualFold(pcr.Value, strings.Repeat("AB", 32)) {
		t.Errorf("wrong PCR value: %+v", pcr)
	}
}

func TestAuditPCRBankIdentity(t *testing.T) {
	s := emptySnapshot()
	s.Startup.PCRs = []inspect.PCR{
		{Bank: 0x000c, Index: 7},
		{Bank: 0x000b, Index: 17},
		{Bank: 0x000b, Index: 7},
		{Bank: 0x0012, Index: 0},
	}
	var ids []string
	for _, item := range projectItems(s) {
		if item.PCR == nil {
			continue
		}
		p := item.PCR
		if p.Algorithm != algLabel(p.Bank) || item.ID != projPCRRef(p.Bank, p.Index) {
			t.Fatalf("inconsistent PCR identity: %v", item)
		}
		ids = append(ids, item.ID)
	}
	if !slices.Equal(ids, []string{"P11-7", "P11-17", "P12-7", "P18-0"}) {
		t.Fatalf("bank/index order: %v", ids)
	}
	if s.Startup.PCRs[0].Bank != 0x000c {
		t.Fatal("projection reordered the source")
	}
	event := projectEvent(inspect.Record{Effects: []inspect.Effect{{Kind: inspect.EffectPCR, Bank: 0x000b, PCRIndex: 7}}})
	if !slices.Equal(event.Refs, []string{ids[0]}) {
		t.Fatalf("PCR 7 joined across banks: %v", event.Refs)
	}
}

func flagNames(flags []attributeBit) []string {
	var names []string
	for _, f := range flags {
		names = append(names, f.Name)
	}
	return names
}

func TestAttributeInterpretation(t *testing.T) {
	ak := objectAttributes(0x50072, 0x23)
	if ak.Mask != "0x00050072" || !slices.Equal(flagNames(ak.Flags), []string{"fixedTPM", "fixedParent", "sensitiveDataOrigin", "userWithAuth", "restricted", "sign"}) || len(ak.Notes) != 2 {
		t.Fatalf("unexpected signing key help: %+v", ak)
	}
	if a := objectAttributes(0x40000, 0x25); a.Flags[0].Name != "encrypt" || len(a.Notes) != 0 {
		t.Fatal("symmetric bit 18 was interpreted as signing")
	}
	if objectAttributes(0x40000, 0x23).Flags[0].Name != "sign" {
		t.Fatal("symmetric name leaked into another object")
	}
	if projObjectItem(inspect.Object{SequenceAlg: 0xb}, false).Attributes != nil {
		t.Fatal("attributed key behavior to a sequence")
	}
	if len(nvAttributes(0x802).Notes) != 1 || len(nvAttributes(0x2).Notes) != 0 {
		t.Fatal("write permission confused with a lock")
	}
	if len(ak.Off) != 8 || len(ak.Flags)+len(ak.Off) != len(objectBits) {
		t.Fatalf("incomplete matrix: %+v", ak)
	}
	for _, mask := range []uint32{0, 0x50072, 0x300b2, 0xffffffff} {
		obj := objectAttributes(mask, 0x23)
		for _, f := range obj.Flags {
			if mask&(1<<f.Bit) == 0 {
				t.Errorf("%s unexpectedly set", f.Name)
			}
		}
		for _, f := range obj.Off {
			if mask&(1<<f.Bit) != 0 {
				t.Errorf("%s unexpectedly clear", f.Name)
			}
		}
	}
	for _, bits := range [][]attributeBit{ak.Flags, ak.Off, append(slices.Clone(ak.Flags), ak.Off...)} {
		seen := map[uint]bool{}
		for _, f := range bits {
			if seen[f.Bit] || f.Bit >= 32 || f.Help == "" || f.Name == "" {
				t.Fatalf("invalid attribute: %+v", f)
			}
			seen[f.Bit] = true
		}
	}
}

func TestTCGCommandReferences(t *testing.T) {
	quote := projectEvent(inspect.Record{Command: 0x158, CommandName: "TPM2_Quote"})
	if quote.Reference == nil || quote.Reference.Clause != "18.4" || quote.Reference.Page != 158 {
		t.Fatalf("Quote reference: %+v", quote.Reference)
	}
	if projectEvent(inspect.Record{Kind: inspect.RecordLifecycle, CommandName: "TPM2_Quote"}).Reference != nil {
		t.Fatal("host event linked as a wire command")
	}
	guide, err := os.ReadFile("../docs/tcg/commands.md")
	if os.IsNotExist(err) {
		t.Skip("standalone module without command directory")
	}
	if err != nil {
		t.Fatal(err)
	}
	rows := regexp.MustCompile("(?m)^\\| §([0-9.]+).*?`(TPM2_\\w+)`.*?\\[Table (\\d+)\\].*?#page=(\\d+)").FindAllStringSubmatch(string(guide), -1)
	if len(rows) != len(commandReferences) {
		t.Fatalf("got %d command links for %d rows", len(commandReferences), len(rows))
	}
	for _, row := range rows {
		ref := commandReferences[row[2]]
		if ref.Clause != row[1] || fmt.Sprint(ref.Table) != row[3] || fmt.Sprint(ref.Page) != row[4] {
			t.Fatalf("reference mismatch for %s", row[2])
		}
	}
}

func TestQuoteSignerUsesFirstHandleLifetime(t *testing.T) {
	r := inspect.Record{Command: 0x158, Handles: []uint32{0x80000001, 0x80000002}, HandleLifetimes: []uint64{3, 5}}
	if projectEvent(r).QuoteSigner != "L3" {
		t.Fatal("missing quote signer")
	}
	r.RC = 0x910
	if projectEvent(r).QuoteSigner != "" {
		t.Fatal("refusal identified as a signature")
	}
	r.RC = 0
	r.HandleLifetimes[0] = 0
	if projectEvent(r).QuoteSigner != "" {
		t.Fatal("unknown signer guessed from another reference")
	}
}

func TestNVMatrix(t *testing.T) {
	// Both manufactured EK certificate slots in the example use this mask.
	const certMask = 0x62072001
	for _, index := range []uint32{0x01c00002, 0x01c0000a} {
		nv := projNVItem(inspect.NV{Index: index, Attributes: certMask, Written: true})
		a := nv.Attributes
		if !slices.Equal(flagNames(a.Flags), []string{"PPWRITE", "WRITEDEFINE", "PPREAD", "OWNERREAD", "AUTHREAD", "NO_DA", "WRITTEN", "PLATFORMCREATE"}) || len(a.Off) != 13 {
			t.Fatalf("EK certificate %#x: %+v", index, a)
		}
	}
	for _, mask := range []uint32{0, certMask, 0x10010000, 0x802, 0x10, 0xffffffff} {
		a := nvAttributes(mask)
		seen := uint32(0)
		for _, f := range append(slices.Clone(a.Flags), a.Off...) {
			bit := uint32(1) << f.Bit
			if f.Name == "" || f.Help == "" || seen&bit != 0 || slices.Contains(a.Flags, f) != (mask&bit != 0) {
				t.Fatalf("bad bit for mask %#x: %+v", mask, f)
			}
			seen |= bit
		}
		if seen != 0xfe0ffc0f {
			t.Fatalf("decoded bits %#x include reserved or type bits, or omit a flag", seen)
		}
	}
	if n := nvAttributes(0x802); !strings.Contains(n.Flags[0].Help, "locked") {
		t.Fatal("write permission did not reflect lock")
	}
	if n := nvAttributes(0x10010000); !strings.Contains(n.Flags[0].Help, "locked") {
		t.Fatal("read permission did not reflect lock")
	}
	if n := nvAttributes(0x20000); !strings.Contains(n.Flags[0].Help, "waiting") {
		t.Fatal("read permission did not reflect uninitialized state")
	}
}

func TestDeviceFactGroups(t *testing.T) {
	s := emptySnapshot()
	s.Startup.OwnerEnabled = true
	s.Startup.EndorsementEnabled = false
	s.Startup.PlatformEnabled = true
	s.Startup.PlatformNVEnabled = false
	s.Instance.Profile = inspect.Profile{NVBufferMax: 768, PlatformCommands: true, MLDSA: true, DigestCommands: true}
	s.Instance.Profile.PolicyExtensions = true
	s.Instance.Profile.PCRAuthMask = 1<<16 | 1<<23
	s.Instance.Limits.PCRCount = 24
	s.Instance.Limits.MaxCommandSize = 4096
	s.Persistent.PCRPolicy = make([]byte, 32)
	for _, disabled := range []bool{false, true} {
		s.Persistent.ClearDisabled = disabled
		s.Instance.Profile.NVReadOffsetRangeError = disabled
		got := make(map[string]string)
		for _, group := range projDeviceItem(s).DeviceGroups {
			for _, fact := range group.Facts {
				got[group.Title+"/"+fact[0]] = fact[1]
			}
		}
		clear, offset := "Enabled", "TPM_RC_VALUE"
		if disabled {
			clear, offset = "Disabled", "TPM_RC_NV_RANGE"
		}
		for key, want := range map[string]string{
			"Hierarchies/Owner": "On", "Hierarchies/Endorsement": "Off",
			"Hierarchies/Platform": "On", "Hierarchies/Platform NV": "Off",
			"Hierarchies/Clear command": clear, "Profile/Platform commands": "On",
			"Profile/Digest commands":                       "On",
			"Profile/PolicyCapability and PolicyParameters": "On",
			"Profile/PCR authorization group":               "16, 23",
			"Profile/PCR policy":                            "Required",
			"Profile/ML-DSA-65":                             "On",
			"Profile/NV buffer max":                         "768 bytes", "Profile/NV_Read offset past end": offset,
			"Limits/Command size": "4096 bytes",
		} {
			if got[key] != want {
				t.Errorf("%s = %q, want %q", key, got[key], want)
			}
		}
	}
}

func TestEKCertificateLabelsFollowProvisionedStatus(t *testing.T) {
	const rsa, ecc = 0x01C00002, 0x01C0000A
	for _, tc := range []struct {
		name        string
		nv          inspect.NV
		provisioned bool
		title       string
	}{
		{"rsa provisioned", inspect.NV{Index: rsa, ProvisionedEK: true}, true, "EK certificate · RSA-2048 (L-1)"},
		{"ecc provisioned", inspect.NV{Index: ecc, ProvisionedEK: true}, true, "EK certificate · ECC P-256 (L-2)"},
		{"replacement at rsa slot", inspect.NV{Index: rsa, Kind: 0, Size: 1}, false, "NV index"},
		{"replacement at ecc slot", inspect.NV{Index: ecc, Kind: 0, Size: 1}, false, "NV index"},
		{"other index", inspect.NV{Index: 0x01500020}, false, "NV index"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			item := projNVItem(tc.nv)
			if item.ProvisionedEK != tc.provisioned || item.Title != tc.title {
				t.Fatalf("item = %+v, want provisioned=%t title=%q", item, tc.provisioned, tc.title)
			}
		})
	}
}

func TestEKCertificateReplacementSeparatesIdentities(t *testing.T) {
	const ecc = 0x01C0000A
	findNVItem := func(c auditCapture, index uint32) *auditItem {
		t.Helper()
		for i := range c.Items {
			if c.Items[i].ID == projNVRef(index) {
				return &c.Items[i]
			}
		}
		t.Fatalf("NV item %#x missing", index)
		return nil
	}
	checkEK := func(t *testing.T, c auditCapture, wantSlot bool) {
		t.Helper()
		keys := 0
		for _, item := range c.Items {
			if item.Status != "Manufactured" {
				continue
			}
			keys++
			want := ""
			if item.ID == "EK1" && wantSlot {
				want = projNVRef(ecc)
			}
			if item.Certificate != want {
				t.Errorf("%s certificate = %s want %s", item.Title, item.Certificate, want)
			}
		}
		if keys != 2 {
			t.Errorf("got %d manufactured keys", keys)
		}
	}

	t.Run("provisioned control", func(t *testing.T) {
		src := &staticSource{snap: populatedSnapshot(), records: populatedRecords()}
		h := Handler(src)
		c := readView(t, h, 200)
		item := findNVItem(c, ecc)
		if !item.ProvisionedEK || item.Title != "EK certificate · ECC P-256 (L-2)" {
			t.Fatalf("provisioned EK certificate item = %+v", item)
		}
		checkEK(t, c, true)
	})

	t.Run("one byte owner replacement", func(t *testing.T) {
		snap := populatedSnapshot()
		snap.Persistent.NV[0] = inspect.NV{
			Index: ecc, Kind: 0, Size: 1, Attributes: 0x00040001,
			Name: []byte{0x00, 0x0B, 0x0C, 0x0F}, NameAlg: 0x000B, Written: true,
		}
		src := &staticSource{snap: snap, records: populatedRecords()}
		h := Handler(src)
		c := readView(t, h, 200)
		item := findNVItem(c, ecc)
		if item.ProvisionedEK || item.Title != "NV index" {
			t.Fatalf("replacement item = %+v", item)
		}
		checkEK(t, c, false)
	})
}

func TestMLDSAProjection(t *testing.T) {
	item := projObjectItem(inspect.Object{Public: inspect.Public{Type: 0x00a1, Scheme: 0x00a1, NameAlg: 12, PublicKeyBytes: 1952}}, false)
	facts := map[string]string{}
	for _, f := range item.Facts {
		facts[f[0]] = f[1]
	}
	if facts["Type"] != "ML-DSA-65" || facts["Scheme"] != "ML-DSA" || facts["Public key"] != "1952 bytes" {
		t.Fatal(facts)
	}
}
