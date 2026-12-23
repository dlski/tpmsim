package conformance_test

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func sequenceTestAuth(handle tpm2.TPMHandle, auth []byte) tpm2.AuthHandle {
	return tpm2.AuthHandle{
		Handle: handle,
		Name:   tpm2.TPM2BName{},
		Auth:   tpm2.PasswordAuth(auth),
	}
}

func sequenceTestDigest(alg tpm2.TPMAlgID, data []byte) []byte {
	switch alg {
	case tpm2.TPMAlgSHA1:
		s := sha1.Sum(data)
		return s[:]
	case tpm2.TPMAlgSHA256:
		s := sha256.Sum256(data)
		return s[:]
	case tpm2.TPMAlgSHA384:
		s := sha512.Sum384(data)
		return s[:]
	case tpm2.TPMAlgSHA512:
		s := sha512.Sum512(data)
		return s[:]
	}
	return nil
}

func sequenceTestDigestSize(alg tpm2.TPMAlgID) int {
	switch alg {
	case tpm2.TPMAlgSHA1:
		return 20
	case tpm2.TPMAlgSHA256:
		return 32
	case tpm2.TPMAlgSHA384:
		return 48
	case tpm2.TPMAlgSHA512:
		return 64
	}
	return 0
}

func sequenceTestSend(t *testing.T, s *tpmsim.TPM, cmd []byte) (uint32, []byte) {
	t.Helper()
	rsp, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(tpm2.TPMCCEventSequenceComplete), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("response has %d bytes: %x", len(rsp), rsp)
	}
	rc := binary.BigEndian.Uint32(rsp[6:10])
	if rc != 0 {
		return rc, nil
	}
	body := rsp[10:]
	if binary.BigEndian.Uint16(rsp[:2]) == uint16(tpm2.TPMSTSessions) {
		if len(body) < 4 {
			t.Fatalf("session response lacks parameterSize: %x", rsp)
		}
		n := int(binary.BigEndian.Uint32(body[:4]))
		if n < 0 || len(body)-4 < n {
			t.Fatalf("session response parameterSize %d exceeds body %d", n, len(body)-4)
		}
		return rc, append([]byte(nil), body[4:4+n]...)
	}
	return rc, append([]byte(nil), body...)
}

func sequenceTestAppendAuth(dst []byte, auth []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(tpm2.TPMRSPW))
	dst = binary.BigEndian.AppendUint16(dst, 0) // nonce
	dst = append(dst, 1)                        // continueSession
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(auth)))
	return append(dst, auth...)
}

func sequenceTestEventFrame(pcr, seq tpm2.TPMHandle, seqAuth, data []byte) []byte {
	var auth []byte
	auth = sequenceTestAppendAuth(auth, nil) // PCR handle auth
	auth = sequenceTestAppendAuth(auth, seqAuth)
	params := binary.BigEndian.AppendUint16(nil, uint16(len(data)))
	params = append(params, data...)

	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(pcr))
	body = binary.BigEndian.AppendUint32(body, uint32(seq))
	body = binary.BigEndian.AppendUint32(body, uint32(len(auth)))
	body = append(body, auth...)
	body = append(body, params...)

	out := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
	out = binary.BigEndian.AppendUint32(out, uint32(10+len(body)))
	out = binary.BigEndian.AppendUint32(out, uint32(tpm2.TPMCCEventSequenceComplete))
	return append(out, body...)
}

func sequenceTestParseDigests(t *testing.T, params []byte) []tpm2.TPMTHA {
	t.Helper()
	if len(params) < 4 {
		t.Fatalf("digest list has %d bytes: %x", len(params), params)
	}
	count := int(binary.BigEndian.Uint32(params[:4]))
	off := 4
	out := make([]tpm2.TPMTHA, 0, count)
	for i := 0; i < count; i++ {
		if len(params)-off < 2 {
			t.Fatalf("digest %d lacks algorithm", i)
		}
		alg := tpm2.TPMAlgID(binary.BigEndian.Uint16(params[off : off+2]))
		off += 2
		size := sequenceTestDigestSize(alg)
		if size == 0 || len(params)-off < size {
			t.Fatalf("digest %d alg %#x size %d leaves %d bytes", i, alg, size, len(params)-off)
		}
		digest := append([]byte(nil), params[off:off+size]...)
		off += size
		out = append(out, tpm2.TPMTHA{HashAlg: alg, Digest: digest})
	}
	if off != len(params) {
		t.Fatalf("digest list has %d trailing bytes", len(params)-off)
	}
	return out
}

func sequenceTestPCR16(t *testing.T, tr interface {
	Send([]byte) ([]byte, error)
}) *tpm2.PCRReadResponse {
	t.Helper()
	mask := []byte{0, 0, 0x01} // PCR 16
	sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA1, PCRSelect: mask},
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: mask},
		{Hash: tpm2.TPMAlgSHA384, PCRSelect: mask},
		{Hash: tpm2.TPMAlgSHA512, PCRSelect: mask},
	}}
	r, err := (tpm2.PCRRead{PCRSelectionIn: sel}).Execute(tr)
	if err != nil {
		t.Fatalf("PCR_Read: %v", err)
	}
	return r
}

func TestHashSequenceChunkedFinalizeAndTickets(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("hash-sequence")))
	tr := s.Transport()
	const pass = "sequence-password"

	data := bytes.Repeat([]byte("chunked-sequence-data-"), 120)
	start, err := (tpm2.HashSequenceStart{
		Auth:    tpm2.TPM2BAuth{Buffer: []byte(pass)},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart: %v", err)
	}
	auth := sequenceTestAuth(start.SequenceHandle, []byte(pass))
	for _, chunk := range [][]byte{data[:900], data[900:1800]} {
		if _, err := (tpm2.SequenceUpdate{
			SequenceHandle: auth,
			Buffer:         tpm2.TPM2BMaxBuffer{Buffer: chunk},
		}).Execute(tr); err != nil {
			t.Fatalf("SequenceUpdate: %v", err)
		}
	}
	done, err := (tpm2.SequenceComplete{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: data[1800:]},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("SequenceComplete: %v", err)
	}
	want := sha256.Sum256(data)
	if !bytes.Equal(done.Result.Buffer, want[:]) {
		t.Fatalf("digest %x, want %x", done.Result.Buffer, want[:])
	}
	if done.Validation.Tag != tpm2.TPMSTHashCheck || done.Validation.Hierarchy != tpm2.TPMRHOwner || len(done.Validation.Digest.Buffer) != 64 {
		t.Fatalf("unexpected ticket %+v", done.Validation)
	}
	if _, err := (tpm2.SequenceUpdate{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("after")},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("update after completion: %v, want TPM_RC_REFERENCE_H0", err)
	}

	// The sequence ticket and digest agree with TPM2_Hash for an ordinary safe
	// first block.
	parityData := []byte("abcd")
	start, err = (tpm2.HashSequenceStart{Auth: tpm2.TPM2BAuth{Buffer: []byte(pass)}, HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart parity: %v", err)
	}
	auth = sequenceTestAuth(start.SequenceHandle, []byte(pass))
	seqDone, err := (tpm2.SequenceComplete{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: parityData},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("SequenceComplete parity: %v", err)
	}
	hashDone, err := (tpm2.Hash{
		Data:      tpm2.TPM2BMaxBuffer{Buffer: parityData},
		HashAlg:   tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash parity: %v", err)
	}
	if !bytes.Equal(seqDone.Result.Buffer, hashDone.OutHash.Buffer) ||
		seqDone.Validation.Tag != hashDone.Validation.Tag ||
		seqDone.Validation.Hierarchy != hashDone.Validation.Hierarchy ||
		!bytes.Equal(seqDone.Validation.Digest.Buffer, hashDone.Validation.Digest.Buffer) {
		t.Fatalf("sequence %+v/%x differs from Hash %+v/%x", seqDone.Validation, seqDone.Result.Buffer, hashDone.Validation, hashDone.OutHash.Buffer)
	}

	// A generated value in the first block yields the same null ticket as Hash,
	// while later blocks do not retroactively change first-block safety.
	generated := []byte{0xff, 0x54, 0x43, 0x47, 0x01, 0x02}
	start, err = (tpm2.HashSequenceStart{Auth: tpm2.TPM2BAuth{Buffer: []byte(pass)}, HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart generated: %v", err)
	}
	auth = sequenceTestAuth(start.SequenceHandle, []byte(pass))
	seqDone, err = (tpm2.SequenceComplete{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: generated},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("SequenceComplete generated: %v", err)
	}
	hashDone, err = (tpm2.Hash{
		Data:      tpm2.TPM2BMaxBuffer{Buffer: generated},
		HashAlg:   tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash generated: %v", err)
	}
	if seqDone.Validation.Hierarchy != tpm2.TPMRHNull || len(seqDone.Validation.Digest.Buffer) != 0 ||
		hashDone.Validation.Hierarchy != tpm2.TPMRHNull || len(hashDone.Validation.Digest.Buffer) != 0 {
		t.Fatalf("generated prefix tickets differ from null: sequence %+v hash %+v", seqDone.Validation, hashDone.Validation)
	}

	safeThenGenerated := append([]byte("safe"), generated...)
	start, err = (tpm2.HashSequenceStart{Auth: tpm2.TPM2BAuth{Buffer: []byte(pass)}, HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart first-block: %v", err)
	}
	auth = sequenceTestAuth(start.SequenceHandle, []byte(pass))
	if _, err := (tpm2.SequenceUpdate{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: safeThenGenerated[:4]},
	}).Execute(tr); err != nil {
		t.Fatalf("SequenceUpdate first-block: %v", err)
	}
	seqDone, err = (tpm2.SequenceComplete{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: safeThenGenerated[4:]},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("SequenceComplete first-block: %v", err)
	}
	hashDone, err = (tpm2.Hash{
		Data:      tpm2.TPM2BMaxBuffer{Buffer: safeThenGenerated},
		HashAlg:   tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Hash first-block: %v", err)
	}
	if seqDone.Validation.Hierarchy != tpm2.TPMRHOwner || len(seqDone.Validation.Digest.Buffer) != 64 ||
		!bytes.Equal(seqDone.Validation.Digest.Buffer, hashDone.Validation.Digest.Buffer) {
		t.Fatalf("first-block ticket %+v does not match Hash %+v", seqDone.Validation, hashDone.Validation)
	}
}

func TestHashSequenceErrorsAndSlots(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("hash-sequence-errors")), tpmsim.WithMaxObjects(1))
	tr := s.Transport()
	const pass = "slot-password"

	if _, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA3256}).Execute(tr); !errors.Is(err, tpm2.TPMRCHash) {
		t.Fatalf("HashSequenceStart unsupported alg: %v, want TPM_RC_HASH", err)
	}
	start, err := (tpm2.HashSequenceStart{
		Auth:    tpm2.TPM2BAuth{Buffer: []byte(pass)},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart: %v", err)
	}
	if _, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA256}).Execute(tr); !errors.Is(err, tpm2.TPMRCObjectMemory) {
		t.Fatalf("second sequence with one slot: %v, want TPM_RC_OBJECT_MEMORY", err)
	}
	auth := sequenceTestAuth(start.SequenceHandle, []byte(pass))
	if _, err := (tpm2.SequenceUpdate{
		SequenceHandle: sequenceTestAuth(start.SequenceHandle, []byte("wrong")),
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("ignored")},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("SequenceUpdate wrong auth: %v, want TPM_RC_BAD_AUTH", err)
	}
	if _, err := (tpm2.SequenceUpdate{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: make([]byte, 1025)},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("SequenceUpdate oversized buffer: %v, want TPM_RC_SIZE", err)
	}
	done, err := (tpm2.SequenceComplete{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("final")},
		Hierarchy:      tpm2.TPMRHNull,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("SequenceComplete after rejected updates: %v", err)
	}
	want := sha256.Sum256([]byte("final"))
	if !bytes.Equal(done.Result.Buffer, want[:]) {
		t.Fatalf("failed updates changed sequence state: %x, want %x", done.Result.Buffer, want[:])
	}
	if done.Validation.Hierarchy != tpm2.TPMRHNull || len(done.Validation.Digest.Buffer) != 0 {
		t.Fatalf("null hierarchy ticket %+v", done.Validation)
	}
	if _, err := (tpm2.HashSequenceStart{Auth: tpm2.TPM2BAuth{Buffer: []byte(pass)}, HashAlg: tpm2.TPMAlgSHA256}).Execute(tr); err != nil {
		t.Fatalf("slot was not released after completion: %v", err)
	}
}

func TestEventSequenceMultiBankAndExtend(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("event-sequence")))
	tr := s.Transport()
	const pass = "event-password"

	start, err := (tpm2.HashSequenceStart{
		Auth:    tpm2.TPM2BAuth{Buffer: []byte(pass)},
		HashAlg: tpm2.TPMAlgNull,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart event: %v", err)
	}
	auth := sequenceTestAuth(start.SequenceHandle, []byte(pass))
	if _, err := (tpm2.SequenceComplete{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("not-a-hash-seq")},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCMode) {
		t.Fatalf("SequenceComplete on event sequence: %v, want TPM_RC_MODE", err)
	}

	data := bytes.Repeat([]byte("event-data-"), 150)
	for _, chunk := range [][]byte{data[:1000], data[1000:1200]} {
		if _, err := (tpm2.SequenceUpdate{
			SequenceHandle: auth,
			Buffer:         tpm2.TPM2BMaxBuffer{Buffer: chunk},
		}).Execute(tr); err != nil {
			t.Fatalf("event SequenceUpdate: %v", err)
		}
	}
	before := sequenceTestPCR16(t, tr)
	rc, params := sequenceTestSend(t, s, sequenceTestEventFrame(16, start.SequenceHandle, []byte(pass), data[1200:]))
	if rc != 0 {
		t.Fatalf("EventSequenceComplete rc=0x%x", rc)
	}
	digests := sequenceTestParseDigests(t, params)
	wantAlgs := []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA256, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512}
	if len(digests) != len(wantAlgs) {
		t.Fatalf("event returned %d banks, want %d: %+v", len(digests), len(wantAlgs), digests)
	}
	byAlg := make(map[tpm2.TPMAlgID][]byte, len(digests))
	for i, got := range digests {
		if got.HashAlg != wantAlgs[i] {
			t.Fatalf("bank %d alg %#x, want %#x", i, got.HashAlg, wantAlgs[i])
		}
		want := sequenceTestDigest(got.HashAlg, data)
		if !bytes.Equal(got.Digest, want) {
			t.Fatalf("bank %#x digest %x, want %x", got.HashAlg, got.Digest, want)
		}
		byAlg[got.HashAlg] = got.Digest
	}
	after := sequenceTestPCR16(t, tr)
	if len(before.PCRValues.Digests) != len(wantAlgs) || len(after.PCRValues.Digests) != len(wantAlgs) {
		t.Fatalf("PCR16 banks before=%d after=%d", len(before.PCRValues.Digests), len(after.PCRValues.Digests))
	}
	for i, alg := range wantAlgs {
		old := before.PCRValues.Digests[i].Buffer
		extended := append(append([]byte(nil), old...), byAlg[alg]...)
		want := sequenceTestDigest(alg, extended)
		if !bytes.Equal(after.PCRValues.Digests[i].Buffer, want) {
			t.Fatalf("PCR16 bank %#x not extended: got %x want %x", alg, after.PCRValues.Digests[i].Buffer, want)
		}
	}
}

func TestEventSequenceLocalityAndStateErrors(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("event-sequence-errors")))
	tr := s.Transport()
	const pass = "locality-password"

	start, err := (tpm2.HashSequenceStart{
		Auth:    tpm2.TPM2BAuth{Buffer: []byte(pass)},
		HashAlg: tpm2.TPMAlgNull,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart event: %v", err)
	}
	auth := sequenceTestAuth(start.SequenceHandle, []byte(pass))
	if _, err := (tpm2.SequenceUpdate{
		SequenceHandle: auth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("head-")},
	}).Execute(tr); err != nil {
		t.Fatalf("SequenceUpdate: %v", err)
	}
	rc, _ := sequenceTestSend(t, s, sequenceTestEventFrame(17, start.SequenceHandle, []byte(pass), []byte("bad-")))
	if rc != uint32(tpm2.TPMRCLocality) {
		t.Fatalf("EventSequenceComplete on PCR17 rc=0x%x, want TPM_RC_LOCALITY", rc)
	}
	rc, params := sequenceTestSend(t, s, sequenceTestEventFrame(tpm2.TPMRHNull, start.SequenceHandle, []byte(pass), []byte("tail")))
	if rc != 0 {
		t.Fatalf("EventSequenceComplete after locality error rc=0x%x", rc)
	}
	digests := sequenceTestParseDigests(t, params)
	for _, got := range digests {
		want := sequenceTestDigest(got.HashAlg, []byte("head-tail"))
		if !bytes.Equal(got.Digest, want) {
			t.Fatalf("bank %#x digest %x after rejected completion, want %x", got.HashAlg, got.Digest, want)
		}
	}

	hashStart, err := (tpm2.HashSequenceStart{
		Auth:    tpm2.TPM2BAuth{Buffer: []byte(pass)},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HashSequenceStart hash: %v", err)
	}
	hashAuth := sequenceTestAuth(hashStart.SequenceHandle, []byte(pass))
	rc, _ = sequenceTestSend(t, s, sequenceTestEventFrame(tpm2.TPMRHNull, hashStart.SequenceHandle, []byte(pass), []byte("ignored")))
	wantMode := uint32(tpm2.TPMRCMode) | (2 << 8) // handle error, sequenceHandle is handle 2
	if rc != wantMode {
		t.Fatalf("EventSequenceComplete on hash sequence rc=0x%x, want 0x%x", rc, wantMode)
	}
	done, err := (tpm2.SequenceComplete{
		SequenceHandle: hashAuth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("body")},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("SequenceComplete after mode error: %v", err)
	}
	want := sha256.Sum256([]byte("body"))
	if !bytes.Equal(done.Result.Buffer, want[:]) {
		t.Fatalf("mode error changed hash sequence: %x, want %x", done.Result.Buffer, want[:])
	}
}
