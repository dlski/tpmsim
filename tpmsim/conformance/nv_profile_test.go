package conformance_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

const (
	nvOffsetTestIndex          = tpm2.TPMHandle(0x01500071)
	nvOffsetTestUnwrittenIndex = tpm2.TPMHandle(0x01500072)
)

func defineNVOffsetTestIndex(t *testing.T, s *tpmsim.TPM, idx tpm2.TPMHandle, dataSize int, data []byte) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, AuthWrite: true, NoDA: true},
		DataSize:   uint16(dataSize),
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	if data != nil {
		if _, err := (tpm2.NVWrite{
			AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			Data: tpm2.TPM2BMaxNVBuffer{Buffer: data},
		}).Execute(s.Transport()); err != nil {
			t.Fatalf("NV_Write(0x%x): %v", uint32(idx), err)
		}
	}
	return named
}

func nvRawRC(t *testing.T, err error) uint32 {
	t.Helper()
	var code tpm2.TPMRC
	if !errors.As(err, &code) {
		t.Fatalf("%v is not a TPM_RC", err)
	}
	return uint32(code)
}

func nvOffsetRead(t *testing.T, s *tpmsim.TPM, named tpm2.NamedHandle, auth tpm2.TPMHandle, size, offset uint16) ([]byte, uint32) {
	t.Helper()
	cmd := tpm2.NVRead{
		AuthHandle: auth, NVIndex: named, Size: size, Offset: offset,
	}
	if auth == named.Handle {
		cmd.AuthHandle = named
	}
	r, err := cmd.Execute(s.Transport())
	if err != nil {
		return nil, nvRawRC(t, err)
	}
	return append([]byte(nil), r.Data.Buffer...), 0
}

func TestProfileNVReadOffsetRangeError(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 16)
	seed := []byte("nv-read-offset-range")
	open := func(t *testing.T, p tpmsim.Profile) (*tpmsim.TPM, tpm2.NamedHandle, tpm2.NamedHandle) {
		t.Helper()
		s, err := tpmsim.NewBuilder().Profile(p).Inspect().With(tpmsim.WithSeed(seed)).Open()
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		t.Cleanup(func() { _ = s.Close() })
		written := defineNVOffsetTestIndex(t, s, nvOffsetTestIndex, len(payload), payload)
		unwritten := defineNVOffsetTestIndex(t, s, nvOffsetTestUnwrittenIndex, len(payload), nil)
		return s, written, unwritten
	}

	def, defWritten, defUnwritten := open(t, tpmsim.DefaultProfile())
	alt, altWritten, altUnwritten := open(t, tpmsim.DefaultProfile().WithNVReadOffsetRangeError())

	defSnap, err := def.Snapshot()
	if err != nil {
		t.Fatalf("default Snapshot: %v", err)
	}
	if defSnap.Instance.Profile.NVReadOffsetRangeError {
		t.Fatal("default profile exposes NVReadOffsetRangeError")
	}
	altSnap, err := alt.Snapshot()
	if err != nil {
		t.Fatalf("alternate Snapshot: %v", err)
	}
	if !altSnap.Instance.Profile.NVReadOffsetRangeError {
		t.Fatal("WithNVReadOffsetRangeError not exposed in snapshot profile")
	}
	if !bytes.Equal(defWritten.Name.Buffer, altWritten.Name.Buffer) ||
		!bytes.Equal(defUnwritten.Name.Buffer, altUnwritten.Name.Buffer) {
		t.Fatal("instances have different NV names for identical inputs")
	}

	wantParam1 := uint32(tpm2.TPMRCValue) | 0x40 | (1 << 8)
	wantParam2 := uint32(tpm2.TPMRCValue) | 0x40 | (2 << 8)
	wantRange := uint32(tpm2.TPMRCNVRange)
	cases := []struct {
		name        string
		size        uint16
		offset      uint16
		wantDefault uint32
		wantAlt     uint32
		wantData    []byte
	}{
		{"success", 8, 0, 0, 0, payload[:8]},
		{"offset-past-end", 1, uint16(len(payload) + 1), wantParam2, wantRange, nil},
		{"offset-at-end", 1, uint16(len(payload)), wantRange, wantRange, nil},
		{"span-past-end", 8, 10, wantRange, wantRange, nil},
		{"oversize-before-offset", 1025, uint16(len(payload) + 1), wantParam1, wantParam1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defData, defRC := nvOffsetRead(t, def, defWritten, tpm2.TPMRHOwner, tc.size, tc.offset)
			altData, altRC := nvOffsetRead(t, alt, altWritten, tpm2.TPMRHOwner, tc.size, tc.offset)
			if defRC != tc.wantDefault {
				t.Errorf("default raw TPM_RC = 0x%x, want 0x%x", defRC, tc.wantDefault)
			}
			if altRC != tc.wantAlt {
				t.Errorf("alternate raw TPM_RC = 0x%x, want 0x%x", altRC, tc.wantAlt)
			}
			if tc.wantData != nil && (!bytes.Equal(defData, tc.wantData) || !bytes.Equal(altData, tc.wantData)) {
				t.Errorf("read data differs: %x / %x, want %x", defData, altData, tc.wantData)
			}
		})
	}

	wantUninitialized := uint32(tpm2.TPMRCNVUninitialized)
	_, defRC := nvOffsetRead(t, def, defUnwritten, tpm2.TPMRHOwner, 1, uint16(len(payload)+1))
	_, altRC := nvOffsetRead(t, alt, altUnwritten, tpm2.TPMRHOwner, 1, uint16(len(payload)+1))
	if defRC != wantUninitialized || altRC != wantUninitialized {
		t.Fatalf("unwritten offset reads = 0x%x/0x%x, want 0x%x", defRC, altRC, wantUninitialized)
	}

	wantAuth := uint32(tpm2.TPMRCNVAuthorization)
	_, defRC = nvOffsetRead(t, def, defWritten, nvOffsetTestIndex, 1, uint16(len(payload)+1))
	_, altRC = nvOffsetRead(t, alt, altWritten, nvOffsetTestIndex, 1, uint16(len(payload)+1))
	if defRC != wantAuth || altRC != wantAuth {
		t.Fatalf("unauthorized offset reads = 0x%x/0x%x, want 0x%x", defRC, altRC, wantAuth)
	}

	writePastEnd := func(s *tpmsim.TPM, named tpm2.NamedHandle) uint32 {
		t.Helper()
		_, err := (tpm2.NVWrite{
			AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte{0x33}}, Offset: uint16(len(payload) + 1),
		}).Execute(s.Transport())
		if err == nil {
			t.Fatal("NV_Write past end succeeded")
		}
		return nvRawRC(t, err)
	}
	if defRC, altRC = writePastEnd(def, defWritten), writePastEnd(alt, altWritten); defRC != wantParam2 || altRC != wantParam2 {
		t.Fatalf("write past end = 0x%x/0x%x, want 0x%x", defRC, altRC, wantParam2)
	}

	remove := alt.Inject(tpmsim.Fault{
		Kind: tpmsim.FaultRetry, Times: 1,
		Match: func(r tpmsim.Request) bool { return r.Command == tpm2.TPMCCNVRead },
	})
	defer remove()
	if _, rc := nvOffsetRead(t, alt, altWritten, tpm2.TPMRHOwner, 1, uint16(len(payload)+1)); rc != uint32(tpm2.TPMRCRetry) {
		t.Fatalf("transient injected read = 0x%x, want 0x%x", rc, uint32(tpm2.TPMRCRetry))
	}
	if _, rc := nvOffsetRead(t, alt, altWritten, tpm2.TPMRHOwner, 1, uint16(len(payload)+1)); rc != wantRange {
		t.Fatalf("read after transient fault = 0x%x, want 0x%x", rc, wantRange)
	}
	if events := alt.Events(); len(events) != 1 || events[0].Kind != tpmsim.FaultRetry {
		t.Fatalf("fault events = %+v, want one transient retry", events)
	}
}

func TestPlatformNVWriteLimits(t *testing.T) {
	profile := tpmsim.DefaultProfile().WithPlatformCommands().WithNVBufferMax(768)
	s, err := tpmsim.NewBuilder().Profile(profile).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	named := defineNVOffsetTestIndex(t, s, nvOffsetTestIndex, 2048, nil)
	for _, tc := range []struct {
		size int
		want uint32
	}{
		{1025, uint32(tpm2.TPMRCSize) | 0x140},
		{769, uint32(tpm2.TPMRCValue) | 0x140},
	} {
		_, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			Data: tpm2.TPM2BMaxNVBuffer{Buffer: make([]byte, tc.size)}}).Execute(s.Transport())
		if got := nvRawRC(t, err); got != tc.want {
			t.Fatalf("NV_Write(%d) rc=%#x, want %#x", tc.size, got, tc.want)
		}
		pub, err := (tpm2.NVReadPublic{NVIndex: named.Handle}).Execute(s.Transport())
		if err != nil || !bytes.Equal(pub.NVName.Buffer, named.Name.Buffer) {
			t.Fatalf("NV_Write(%d) failed to preserve Name: %v", tc.size, err)
		}
	}
}
