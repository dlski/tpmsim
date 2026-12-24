package tpmsim

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

func openNVSpecialTPM(t *testing.T) *TPM {
	t.Helper()
	s, err := openWithProfile(
		DefaultProfile().WithPlatformCommands(), false, 0,
		WithSeed([]byte("nv-special-test")),
	)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func nvSpecialAttrs(nt tpm2.TPMNT) tpm2.TPMANV {
	return tpm2.TPMANV{
		NT: nt, OwnerRead: true, OwnerWrite: true,
		AuthRead: true, AuthWrite: true, NoDA: true,
	}
}

func defineNVSpecial(t *testing.T, s *TPM, idx tpm2.TPMHandle, nt tpm2.TPMNT, alg tpm2.TPMAlgID, size uint16, attrs tpm2.TPMANV) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: alg,
		Attributes: attrs, DataSize: size,
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(pub),
	}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
}

func nvSpecialCall(t *testing.T, s *TPM, cc tpm2.TPMCC, auth, idx tpm2.TPMHandle, params []byte) (uint32, []byte) {
	t.Helper()
	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(auth))
	body = binary.BigEndian.AppendUint32(body, uint32(idx))
	var authArea []byte
	authArea = binary.BigEndian.AppendUint32(authArea, uint32(tpm2.TPMRSPW))
	authArea = append(authArea, 0, 0) // empty nonce
	authArea = append(authArea, 0)    // attributes
	authArea = append(authArea, 0, 0) // empty password
	body = binary.BigEndian.AppendUint32(body, uint32(len(authArea)))
	body = append(body, authArea...)
	body = append(body, params...)

	cmd := make([]byte, 10+len(body))
	binary.BigEndian.PutUint16(cmd[0:2], uint16(tpm2.TPMSTSessions))
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	binary.BigEndian.PutUint32(cmd[6:10], uint32(cc))
	copy(cmd[10:], body)
	rsp, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("Send(0x%x) short response: %x", uint32(cc), rsp)
	}
	return binary.BigEndian.Uint32(rsp[6:10]), append([]byte(nil), rsp[10:]...)
}

func nvSpecialTPM2B(data []byte) []byte {
	out := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(out[:2], uint16(len(data)))
	copy(out[2:], data)
	return out
}

func TestNVSpecialRefusals(t *testing.T) {
	s := openNVSpecialTPM(t)
	const (
		counterIdx = tpm2.TPMHandle(0x01500101)
		bitsIdx    = tpm2.TPMHandle(0x01500102)
		extendIdx  = tpm2.TPMHandle(0x01500103)
		ordinary   = tpm2.TPMHandle(0x01500104)
		strictIdx  = tpm2.TPMHandle(0x01500105)
	)
	defineNVSpecial(t, s, counterIdx, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))
	defineNVSpecial(t, s, bitsIdx, tpm2.TPMNTBits, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTBits))
	defineNVSpecial(t, s, extendIdx, tpm2.TPMNTExtend, tpm2.TPMAlgSHA256, 32, nvSpecialAttrs(tpm2.TPMNTExtend))
	defineNVSpecial(t, s, ordinary, tpm2.TPMNTOrdinary, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTOrdinary))
	defineNVSpecial(t, s, strictIdx, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, tpm2.TPMANV{
		NT: tpm2.TPMNTCounter, AuthWrite: true, NoDA: true, Written: false,
	})

	wrongType := rcOf(wire.HandleError(tpm2.TPMRCAttributes, 2))
	missingIndex := rcOf(wire.HandleError(tpm2.TPMRCHandle, 2))
	authRefused := uint32(tpm2.TPMRCNVAuthorization)

	for _, tc := range []struct {
		name   string
		cc     tpm2.TPMCC
		auth   tpm2.TPMHandle
		idx    tpm2.TPMHandle
		params []byte
	}{
		{"increment missing index", tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, 0x0150ffff, nil},
		{"setbits missing index", tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, 0x0150ffff, make([]byte, 8)},
		{"extend missing index", tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, 0x0150ffff, nvSpecialTPM2B([]byte("x"))},
		{"increment wrong type", tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, ordinary, nil},
		{"setbits wrong type", tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, counterIdx, make([]byte, 8)},
		{"extend wrong type", tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, bitsIdx, nvSpecialTPM2B([]byte("x"))},
		{"increment unauthorized", tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, strictIdx, nil},
		{"increment trailing parameter", tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, counterIdx, []byte{0}},
		{"setbits short parameter", tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, bitsIdx, make([]byte, 7)},
		{"setbits trailing parameter", tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, bitsIdx, make([]byte, 9)},
		{"extend truncated parameter", tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, extendIdx, []byte{0, 2, 1}},
		{"extend trailing parameter", tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, extendIdx, append(nvSpecialTPM2B([]byte("x")), 0x99)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := nvSpecialCall(t, s, tc.cc, tc.auth, tc.idx, tc.params)
			var want uint32
			switch {
			case tc.name == "increment missing index" || tc.name == "setbits missing index" || tc.name == "extend missing index":
				want = uint32(missingIndex)
			case tc.name == "increment wrong type" || tc.name == "setbits wrong type" || tc.name == "extend wrong type":
				want = uint32(wrongType)
			case tc.name == "increment unauthorized":
				want = authRefused
			case tc.name == "setbits short parameter":
				want = uint32(tpm2.TPMRCInsufficient) | 0x40 | (1 << 8)
			case tc.name == "setbits trailing parameter":
				want = uint32(tpm2.TPMRCSize)
			case tc.name == "increment trailing parameter":
				want = uint32(tpm2.TPMRCSize)
			case tc.name == "extend truncated parameter":
				want = uint32(tpm2.TPMRCInsufficient) | 0x40 | (1 << 8)
			default:
				want = uint32(tpm2.TPMRCSize)
			}
			if got != want {
				t.Fatalf("rc = 0x%x, want 0x%x", got, want)
			}
		})
	}

	// None of the refused commands changed the target definitions.
	for _, idx := range []tpm2.TPMHandle{counterIdx, bitsIdx, extendIdx, strictIdx} {
		n := s.device.nv.lookup(idx)
		if n.Written || n.Public.Attributes.Written || len(n.Data) != int(n.Public.DataSize) {
			t.Errorf("index 0x%x mutated by refusal: written=%v attr=%v data=%x", uint32(idx), n.Written, n.Public.Attributes.Written, n.Data)
		}
		if !bytes.Equal(n.Data, make([]byte, len(n.Data))) {
			t.Errorf("index 0x%x data changed by refusal: %x", uint32(idx), n.Data)
		}
	}
	if s.device.nv.counterMax != 0 {
		t.Fatalf("counterMax = %d after refusals, want 0", s.device.nv.counterMax)
	}

	// Definition sizes are validated before an index is allocated.
	badCounter := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(0x01500106), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: nvSpecialAttrs(tpm2.TPMNTCounter), DataSize: 7,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(badCounter)}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCSize) {
		t.Errorf("counter define size 7: %v, want TPM_RC_SIZE", err)
	}
	badExtend := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(0x01500107), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: nvSpecialAttrs(tpm2.TPMNTExtend), DataSize: 31,
	}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(badExtend)}).Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCSize) {
		t.Errorf("extend define size 31: %v, want TPM_RC_SIZE", err)
	}
	for _, idx := range []tpm2.TPMHandle{0x01500106, 0x01500107} {
		if s.device.nv.lookup(idx) != nil {
			t.Errorf("invalid definition 0x%x was allocated", uint32(idx))
		}
	}
}

func TestNVSpecialFirstCounterAndHighWater(t *testing.T) {
	s := openNVSpecialTPM(t)
	const (
		aIdx = tpm2.TPMHandle(0x01500111)
		bIdx = tpm2.TPMHandle(0x01500112)
		cIdx = tpm2.TPMHandle(0x01500113)
	)
	a := defineNVSpecial(t, s, aIdx, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))
	b := defineNVSpecial(t, s, bIdx, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))

	inc := func(idx tpm2.TPMHandle, want uint64) {
		t.Helper()
		if got, _ := nvSpecialCall(t, s, tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, idx, nil); got != 0 {
			t.Fatalf("NV_Increment(0x%x): rc=0x%x", uint32(idx), got)
		}
		n := s.device.nv.lookup(idx)
		if !n.Written || !n.Public.Attributes.Written {
			t.Fatalf("index 0x%x not marked written", uint32(idx))
		}
		if got := binary.BigEndian.Uint64(n.Data); got != want {
			t.Fatalf("index 0x%x value = %d, want %d", uint32(idx), got, want)
		}
	}

	inc(aIdx, 1)
	if s.device.nv.counterMax != 1 {
		t.Fatalf("counterMax = %d, want 1", s.device.nv.counterMax)
	}
	inc(aIdx, 2)
	inc(bIdx, 3) // first increment of a new index takes max+1
	inc(bIdx, 4)
	inc(aIdx, 3) // old+1, but below the high-water mark
	if s.device.nv.counterMax != 4 {
		t.Fatalf("counterMax = %d after increment below high water, want 4", s.device.nv.counterMax)
	}

	// Public NV_Read sees the 8-byte big-endian value.
	got, err := (tpm2.NVRead{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: a, Size: 8,
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_Read: %v", err)
	}
	if want := nvPutUint64(3); !bytes.Equal(got.Data.Buffer, want) {
		t.Fatalf("NV_Read = %x, want %x", got.Data.Buffer, want)
	}

	// Deleting and redefining an index does not reset the device high water.
	for _, named := range []tpm2.NamedHandle{a, b} {
		if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: named}).Execute(s.Transport()); err != nil {
			t.Fatalf("NV_UndefineSpace(0x%x): %v", uint32(named.Handle), err)
		}
	}
	_ = defineNVSpecial(t, s, cIdx, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))
	inc(cIdx, 5)
	if s.device.nv.counterMax != 5 {
		t.Fatalf("counterMax = %d, want 5", s.device.nv.counterMax)
	}
}

func TestNVSpecialBitsAndExtend(t *testing.T) {
	s := openNVSpecialTPM(t)
	const (
		bitsIdx   = tpm2.TPMHandle(0x01500121)
		extendIdx = tpm2.TPMHandle(0x01500122)
		extend384 = tpm2.TPMHandle(0x01500123)
	)
	defineNVSpecial(t, s, bitsIdx, tpm2.TPMNTBits, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTBits))
	defineNVSpecial(t, s, extendIdx, tpm2.TPMNTExtend, tpm2.TPMAlgSHA256, 32, nvSpecialAttrs(tpm2.TPMNTExtend))
	defineNVSpecial(t, s, extend384, tpm2.TPMNTExtend, tpm2.TPMAlgSHA384, 48, nvSpecialAttrs(tpm2.TPMNTExtend))

	setBits := func(v uint64) {
		t.Helper()
		params := make([]byte, 8)
		binary.BigEndian.PutUint64(params, v)
		if got, _ := nvSpecialCall(t, s, tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, bitsIdx, params); got != 0 {
			t.Fatalf("NV_SetBits(%#x): rc=0x%x", v, got)
		}
	}
	setBits(0xf0)
	setBits(0x0f)
	bn := s.device.nv.lookup(bitsIdx)
	if !bn.Written || !bn.Public.Attributes.Written || !bytes.Equal(bn.Data, nvPutUint64(0xff)) {
		t.Fatalf("bits value = %x written=%v attr=%v, want ff", bn.Data, bn.Written, bn.Public.Attributes.Written)
	}
	if s.device.nv.counterMax != 0 {
		t.Fatalf("SetBits changed counterMax to %d", s.device.nv.counterMax)
	}

	extend := func(idx tpm2.TPMHandle, data []byte) {
		t.Helper()
		if got, _ := nvSpecialCall(t, s, tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, idx, nvSpecialTPM2B(data)); got != 0 {
			t.Fatalf("NV_Extend(0x%x): rc=0x%x", uint32(idx), got)
		}
	}
	extend(extendIdx, []byte("abc"))
	want1 := sha256.Sum256(append(make([]byte, 32), []byte("abc")...))
	if !bytes.Equal(s.device.nv.lookup(extendIdx).Data, want1[:]) {
		t.Fatalf("first extend = %x, want %x", s.device.nv.lookup(extendIdx).Data, want1)
	}
	extend(extendIdx, []byte("def"))
	want2 := sha256.Sum256(append(append([]byte(nil), want1[:]...), []byte("def")...))
	if !bytes.Equal(s.device.nv.lookup(extendIdx).Data, want2[:]) {
		t.Fatalf("second extend = %x, want %x", s.device.nv.lookup(extendIdx).Data, want2)
	}
	en := s.device.nv.lookup(extendIdx)
	if !en.Written || !en.Public.Attributes.Written {
		t.Fatalf("extend index not marked written")
	}

	extend(extend384, []byte("abc"))
	want384 := sha512.Sum384(append(make([]byte, 48), []byte("abc")...))
	if !bytes.Equal(s.device.nv.lookup(extend384).Data, want384[:]) {
		t.Fatalf("SHA-384 extend = %x, want %x", s.device.nv.lookup(extend384).Data, want384)
	}
}

// errors.Is masks the handle selector. Compare the entire wire code here.
func TestNVWriteSpecialResultPosition(t *testing.T) {
	s := openNVSpecialTPM(t)
	for i, kind := range []tpm2.TPMNT{tpm2.TPMNTCounter, tpm2.TPMNTBits, tpm2.TPMNTExtend} {
		idx := tpm2.TPMHandle(0x01502000 + i)
		size := uint16(8)
		if kind == tpm2.TPMNTExtend {
			size = 32
		}
		defineNVSpecial(t, s, idx, kind, tpm2.TPMAlgSHA256, size, nvSpecialAttrs(kind))
		var params wire.Writer
		params.TPM2B(make([]byte, size))
		params.U16(0)
		code, _ := nvSpecialCall(t, s, tpm2.TPMCCNVWrite, tpm2.TPMRHOwner, idx, params.Bytes())
		if code != uint32(tpm2.TPMRCAttributes) {
			t.Errorf("NV_Write kind %d: 0x%08x, want unindexed ATTRIBUTES", kind, code)
		}
		if s.device.nv.lookup(idx).Written {
			t.Fatal("refusal wrote the index")
		}
	}
}

func TestNVTypeAndAccessPrecedence(t *testing.T) {
	s := openNVSpecialTPM(t)
	const index = tpm2.TPMHandle(0x01502010)
	attrs := nvSpecialAttrs(tpm2.TPMNTCounter)
	attrs.OwnerWrite = false
	defineNVSpecial(t, s, index, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, attrs)
	// Both requests use the wrong index type and lack owner write permission.
	for _, tc := range []struct {
		cc     tpm2.TPMCC
		params []byte
		want   tpm2.TPMRC
	}{
		{tpm2.TPMCCNVWrite, []byte{0, 1, 7, 0, 0}, tpm2.TPMRCNVAuthorization},
		{tpm2.TPMCCNVExtend, []byte{0, 1, 7}, tpm2.TPMRCAttributes | tpm2.TPMRC(2<<8)},
	} {
		code, _ := nvSpecialCall(t, s, tc.cc, tpm2.TPMRHOwner, index, tc.params)
		if code != uint32(tc.want) {
			t.Errorf("%v returned %#x, want %#x", tc.cc, code, tc.want)
		}
		if s.device.nv.lookup(index).Written {
			t.Fatal("refusal wrote the counter")
		}
	}
}
