package conformance_test

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"hash"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func pcrEventOpen(t *testing.T, trace bool, opts ...tpmsim.Option) *tpmsim.TPM {
	t.Helper()
	b := tpmsim.NewBuilder().Profile(tpmsim.DefaultProfile().WithPlatformCommands()).With(opts...)
	if trace {
		b.Trace(64)
	}
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Builder.Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func pcrEventCall(t *testing.T, s *tpmsim.TPM, cc tpm2.TPMCC, handle tpm2.TPMHandle, params []byte) (uint32, []byte) {
	t.Helper()
	frame := make([]byte, 0, 27+len(params))
	frame = binary.BigEndian.AppendUint16(frame, uint16(tpm2.TPMSTSessions))
	frame = binary.BigEndian.AppendUint32(frame, uint32(27+len(params)))
	frame = binary.BigEndian.AppendUint32(frame, uint32(cc))
	frame = binary.BigEndian.AppendUint32(frame, uint32(handle))
	frame = binary.BigEndian.AppendUint32(frame, 9)
	frame = binary.BigEndian.AppendUint32(frame, uint32(tpm2.TPMRSPW))
	frame = binary.BigEndian.AppendUint16(frame, 0)
	frame = append(frame, 0)
	frame = binary.BigEndian.AppendUint16(frame, 0)
	frame = append(frame, params...)
	out, err := s.Transport().Send(frame)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(out) < 10 {
		t.Fatalf("Send(0x%x) response %x", uint32(cc), out)
	}
	code := binary.BigEndian.Uint32(out[6:10])
	if code != 0 {
		return code, append([]byte(nil), out[10:]...)
	}
	if len(out) < 14 || binary.BigEndian.Uint16(out[0:2]) != uint16(tpm2.TPMSTSessions) {
		t.Fatalf("Send(0x%x) success response %x", uint32(cc), out)
	}
	n := int(binary.BigEndian.Uint32(out[10:14]))
	if len(out) < 14+n {
		t.Fatalf("Send(0x%x) parameter size %d exceeds response %x", uint32(cc), n, out)
	}
	return code, append([]byte(nil), out[14:14+n]...)
}

func pcrEventData(data []byte) []byte {
	out := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(out, uint16(len(data)))
	copy(out[2:], data)
	return out
}

func pcrEventParam1(base tpm2.TPMRC) uint32 {
	return uint32(base) | 0x40 | (1 << 8)
}

func pcrEventBanks() []tpm2.TPMAlgID {
	return []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512}
}

func pcrEventDigestSize(alg tpm2.TPMAlgID) int {
	switch alg {
	case tpm2.TPMAlgSHA1:
		return sha1.Size
	case tpm2.TPMAlgSHA256:
		return sha256.Size
	case tpm2.TPMAlgSHA384:
		return sha512.Size384
	case tpm2.TPMAlgSHA512:
		return sha512.Size
	}
	return 0
}

func pcrEventDigest(alg tpm2.TPMAlgID, parts ...[]byte) []byte {
	var h hash.Hash
	switch alg {
	case tpm2.TPMAlgSHA1:
		h = sha1.New()
	case tpm2.TPMAlgSHA256:
		h = sha256.New()
	case tpm2.TPMAlgSHA384:
		h = sha512.New384()
	case tpm2.TPMAlgSHA512:
		h = sha512.New()
	default:
		panic("unsupported test digest algorithm")
	}
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func pcrEventExpectedDigests(data []byte) []tpm2.TPMTHA {
	out := make([]tpm2.TPMTHA, 0, len(pcrEventBanks()))
	for _, alg := range pcrEventBanks() {
		out = append(out, tpm2.TPMTHA{HashAlg: alg, Digest: pcrEventDigest(alg, data)})
	}
	return out
}

func pcrEventParseDigests(t *testing.T, body []byte) []tpm2.TPMTHA {
	t.Helper()
	if len(body) < 4 {
		t.Fatalf("digest list response too short: %x", body)
	}
	n := int(binary.BigEndian.Uint32(body[:4]))
	off := 4
	out := make([]tpm2.TPMTHA, 0, n)
	for i := 0; i < n; i++ {
		if len(body)-off < 2 {
			t.Fatalf("digest %d algorithm truncated: %x", i, body)
		}
		alg := tpm2.TPMAlgID(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		size := pcrEventDigestSize(alg)
		if size == 0 || len(body)-off < size {
			t.Fatalf("digest %d (alg %#x) invalid in %x", i, uint16(alg), body)
		}
		out = append(out, tpm2.TPMTHA{HashAlg: alg, Digest: append([]byte(nil), body[off:off+size]...)})
		off += size
	}
	if off != len(body) {
		t.Fatalf("digest list has %d trailing bytes", len(body)-off)
	}
	return out
}

func pcrEventReadPCR(t *testing.T, s *tpmsim.TPM, idx int) (uint32, map[tpm2.TPMAlgID][]byte) {
	t.Helper()
	mask := make([]byte, 3)
	mask[idx/8] = 1 << uint(idx%8)
	sel := tpm2.TPMLPCRSelection{}
	for _, alg := range pcrEventBanks() {
		sel.PCRSelections = append(sel.PCRSelections, tpm2.TPMSPCRSelection{
			Hash: alg, PCRSelect: append([]byte(nil), mask...),
		})
	}
	r, err := (tpm2.PCRRead{PCRSelectionIn: sel}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("PCRRead(%d): %v", idx, err)
	}
	if len(r.PCRValues.Digests) != len(sel.PCRSelections) {
		t.Fatalf("PCRRead(%d): %d digests, want %d", idx, len(r.PCRValues.Digests), len(sel.PCRSelections))
	}
	out := make(map[tpm2.TPMAlgID][]byte, len(sel.PCRSelections))
	for i, one := range sel.PCRSelections {
		out[one.Hash] = append([]byte(nil), r.PCRValues.Digests[i].Buffer...)
	}
	return r.PCRUpdateCounter, out
}

func pcrEventAllZero(data []byte) bool {
	for _, b := range data {
		if b != 0 {
			return false
		}
	}
	return true
}

func pcrEventCheckDigests(t *testing.T, got, want []tpm2.TPMTHA) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d digests, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].HashAlg != want[i].HashAlg || !bytes.Equal(got[i].Digest, want[i].Digest) {
			t.Fatalf("digest %d = %#x %x, want %#x %x",
				i, uint16(got[i].HashAlg), got[i].Digest, uint16(want[i].HashAlg), want[i].Digest)
		}
	}
}

func TestPCREventDigestOrderAndBanks(t *testing.T) {
	s := pcrEventOpen(t, false, tpmsim.WithSeed([]byte("pcr-event-order")))
	data := []byte("hello")
	rc, body := pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMHandle(7), pcrEventData(data))
	if rc != 0 {
		t.Fatalf("PCR_Event: rc=0x%x", rc)
	}
	pcrEventCheckDigests(t, pcrEventParseDigests(t, body), pcrEventExpectedDigests(data))

	counter, values := pcrEventReadPCR(t, s, 7)
	if counter != 25 {
		t.Fatalf("PCR update counter = %d, want 25 (one increment per extended bank)", counter)
	}
	for _, alg := range pcrEventBanks() {
		old := make([]byte, pcrEventDigestSize(alg))
		want := pcrEventDigest(alg, old, pcrEventDigest(alg, data))
		if !bytes.Equal(values[alg], want) {
			t.Fatalf("PCR7 bank %#x = %x, want %x", uint16(alg), values[alg], want)
		}
	}
}

func TestPCREventNullRefusalsAndMaxBuffer(t *testing.T) {
	s := pcrEventOpen(t, false, tpmsim.WithSeed([]byte("pcr-event-refuse")))
	data := []byte("null-event")
	rc, body := pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMRHNull, pcrEventData(data))
	if rc != 0 {
		t.Fatalf("PCR_Event(TPM_RH_NULL): rc=0x%x", rc)
	}
	pcrEventCheckDigests(t, pcrEventParseDigests(t, body), pcrEventExpectedDigests(data))
	counter, values := pcrEventReadPCR(t, s, 7)
	if counter != 21 || !pcrEventAllZero(values[tpm2.TPMAlgSHA256]) {
		t.Fatalf("TPM_RH_NULL changed PCR7 or counter: counter=%d value=%x", counter, values[tpm2.TPMAlgSHA256])
	}

	// PCR17 is not extendable at locality 0.
	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMHandle(17), pcrEventData([]byte("refused")))
	if rc != uint32(tpm2.TPMRCLocality) || len(body) != 0 {
		t.Fatalf("PCR_Event(17): rc=0x%x body=%x, want TPM_RC_LOCALITY", rc, body)
	}
	counter, values = pcrEventReadPCR(t, s, 17)
	if counter != 21 {
		t.Fatalf("refused PCR_Event changed counter to %d", counter)
	}
	if !bytes.Equal(values[tpm2.TPMAlgSHA256], bytes.Repeat([]byte{0xff}, 32)) {
		t.Fatalf("refused PCR_Event changed PCR17 to %x", values[tpm2.TPMAlgSHA256])
	}

	big := bytes.Repeat([]byte{0x5a}, 1024)
	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMHandle(23), pcrEventData(big))
	if rc != 0 {
		t.Fatalf("PCR_Event(1024 bytes): rc=0x%x", rc)
	}
	pcrEventCheckDigests(t, pcrEventParseDigests(t, body), pcrEventExpectedDigests(big))
	if counter, _ = pcrEventReadPCR(t, s, 23); counter != 25 {
		t.Fatalf("counter after max-buffer event = %d, want 25", counter)
	}

	beforeCounter, beforeValues := pcrEventReadPCR(t, s, 7)
	for _, tc := range []struct {
		name   string
		params []byte
		want   uint32
	}{
		{"missing size", nil, pcrEventParam1(tpm2.TPMRCInsufficient)},
		{"truncated data", []byte{0, 3, 'a', 'b'}, pcrEventParam1(tpm2.TPMRCInsufficient)},
		{"oversize", append([]byte{0x04, 0x01}, make([]byte, 1025)...), pcrEventParam1(tpm2.TPMRCSize)},
		{"trailing", append(pcrEventData([]byte("x")), 0), uint32(tpm2.TPMRCSize)},
	} {
		rc, body = pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMHandle(7), tc.params)
		if rc != tc.want || len(body) != 0 {
			t.Errorf("%s: rc=0x%x body=%x, want 0x%x", tc.name, rc, body, tc.want)
		}
	}
	afterCounter, afterValues := pcrEventReadPCR(t, s, 7)
	if afterCounter != beforeCounter || !bytes.Equal(afterValues[tpm2.TPMAlgSHA256], beforeValues[tpm2.TPMAlgSHA256]) {
		t.Fatalf("refused PCR_Event changed state: counter %d -> %d", beforeCounter, afterCounter)
	}
}

func TestPCRResetPCR16AndPCR7Refusal(t *testing.T) {
	s := pcrEventOpen(t, false, tpmsim.WithSeed([]byte("pcr-reset")))
	rc, body := pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMHandle(16), pcrEventData([]byte("boot")))
	if rc != 0 {
		t.Fatalf("PCR_Event(16): rc=0x%x body=%x", rc, body)
	}
	counterBefore, values16 := pcrEventReadPCR(t, s, 16)
	if counterBefore != 25 || pcrEventAllZero(values16[tpm2.TPMAlgSHA256]) {
		t.Fatalf("before reset: counter=%d PCR16=%x", counterBefore, values16[tpm2.TPMAlgSHA256])
	}

	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCRReset, tpm2.TPMHandle(16), nil)
	if rc != 0 || len(body) != 0 {
		t.Fatalf("PCR_Reset(16): rc=0x%x body=%x", rc, body)
	}
	counterAfter, values16 := pcrEventReadPCR(t, s, 16)
	if counterAfter != counterBefore+1 {
		t.Fatalf("counter after PCR16 reset = %d, want %d", counterAfter, counterBefore+1)
	}
	for _, alg := range pcrEventBanks() {
		if !pcrEventAllZero(values16[alg]) {
			t.Fatalf("PCR16 bank %#x not zero after reset: %x", uint16(alg), values16[alg])
		}
	}

	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMHandle(7), pcrEventData([]byte("keep")))
	if rc != 0 {
		t.Fatalf("PCR_Event(7): rc=0x%x body=%x", rc, body)
	}
	counterBefore, values7 := pcrEventReadPCR(t, s, 7)
	if pcrEventAllZero(values7[tpm2.TPMAlgSHA256]) {
		t.Fatal("PCR7 was not extended")
	}
	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCRReset, tpm2.TPMHandle(7), nil)
	if rc != uint32(tpm2.TPMRCLocality) || len(body) != 0 {
		t.Fatalf("PCR_Reset(7): rc=0x%x body=%x, want TPM_RC_LOCALITY", rc, body)
	}
	counterAfter, afterValues7 := pcrEventReadPCR(t, s, 7)
	if counterAfter != counterBefore || !bytes.Equal(afterValues7[tpm2.TPMAlgSHA256], values7[tpm2.TPMAlgSHA256]) {
		t.Fatalf("refused PCR_Reset(7) changed state: counter %d -> %d", counterBefore, counterAfter)
	}

	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCRReset, tpm2.TPMRHNull, nil)
	if want := uint32(tpm2.TPMRCValue) | (1 << 8); rc != want || len(body) != 0 {
		t.Fatalf("PCR_Reset(TPM_RH_NULL): rc=0x%x body=%x, want 0x%x", rc, body, want)
	}
	counterBefore, _ = pcrEventReadPCR(t, s, 16)
	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCRReset, tpm2.TPMHandle(16), []byte{0})
	if rc != uint32(tpm2.TPMRCSize) || len(body) != 0 {
		t.Fatalf("PCR_Reset(16, trailing): rc=0x%x body=%x, want TPM_RC_SIZE", rc, body)
	}
	counterAfter, values16 = pcrEventReadPCR(t, s, 16)
	if counterAfter != counterBefore || !pcrEventAllZero(values16[tpm2.TPMAlgSHA256]) {
		t.Fatalf("refused PCR_Reset(16, trailing) changed state: counter %d -> %d", counterBefore, counterAfter)
	}
}

func TestPCREventResetTrace(t *testing.T) {
	s := pcrEventOpen(t, true, tpmsim.WithSeed([]byte("pcr-event-trace")))
	data := []byte("trace")
	rc, body := pcrEventCall(t, s, tpm2.TPMCCPCREvent, tpm2.TPMHandle(16), pcrEventData(data))
	if rc != 0 {
		t.Fatalf("PCR_Event(16): rc=0x%x body=%x", rc, body)
	}
	page, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter: %v", err)
	}
	if len(page.Records) == 0 {
		t.Fatal("no trace records")
	}
	rec := page.Records[len(page.Records)-1]
	if len(rec.Effects) != len(pcrEventBanks()) {
		t.Fatalf("event trace effects = %d, want %d", len(rec.Effects), len(pcrEventBanks()))
	}
	for i, alg := range pcrEventBanks() {
		e := rec.Effects[i]
		old := make([]byte, pcrEventDigestSize(alg))
		want := pcrEventDigest(alg, old, pcrEventDigest(alg, data))
		if e.Kind != inspect.EffectPCR || e.PCRIndex != 16 || tpm2.TPMAlgID(e.Bank) != alg || !bytes.Equal(e.Digest, want) {
			t.Fatalf("event trace effect %d = %+v, want bank %#x digest %x", i, e, uint16(alg), want)
		}
	}

	rc, body = pcrEventCall(t, s, tpm2.TPMCCPCRReset, tpm2.TPMHandle(16), nil)
	if rc != 0 || len(body) != 0 {
		t.Fatalf("PCR_Reset(16): rc=0x%x body=%x", rc, body)
	}
	page, err = s.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter reset: %v", err)
	}
	rec = page.Records[len(page.Records)-1]
	if len(rec.Effects) != len(pcrEventBanks()) {
		t.Fatalf("reset trace effects = %d, want %d", len(rec.Effects), len(pcrEventBanks()))
	}
	for i, alg := range pcrEventBanks() {
		e := rec.Effects[i]
		if e.Kind != inspect.EffectPCR || e.PCRIndex != 16 || tpm2.TPMAlgID(e.Bank) != alg || !pcrEventAllZero(e.Digest) {
			t.Fatalf("reset trace effect %d = %+v, want zero bank %#x", i, e, uint16(alg))
		}
	}
}
