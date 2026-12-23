package tpmsim

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	stateimage "github.com/dlski/tpmsim/tpmsim/internal/image"
	"github.com/google/go-tpm/tpm2"
)

type commandAuditReply struct {
	rc   uint32
	body []byte
}

func commandAuditCall(t *testing.T, s *TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, sessions int, params []byte) commandAuditReply {
	t.Helper()
	size := 10 + 4*len(handles) + len(params)
	if sessions > 0 {
		size += 4 + 9*sessions
	}
	frame := make([]byte, 0, size)
	tag := tpm2.TPMSTNoSessions
	if sessions > 0 {
		tag = tpm2.TPMSTSessions
	}
	frame = binary.BigEndian.AppendUint16(frame, uint16(tag))
	frame = binary.BigEndian.AppendUint32(frame, uint32(size))
	frame = binary.BigEndian.AppendUint32(frame, uint32(cc))
	for _, h := range handles {
		frame = binary.BigEndian.AppendUint32(frame, uint32(h))
	}
	if sessions > 0 {
		frame = binary.BigEndian.AppendUint32(frame, uint32(9*sessions))
		for range sessions {
			frame = binary.BigEndian.AppendUint32(frame, uint32(tpm2.TPMRSPW))
			frame = binary.BigEndian.AppendUint16(frame, 0)
			frame = append(frame, 0)
			frame = binary.BigEndian.AppendUint16(frame, 0)
		}
	}
	frame = append(frame, params...)
	rsp, err := s.Transport().Send(frame)
	if err != nil {
		t.Fatalf("Send(0x%x): %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("Send(0x%x): short response %x", uint32(cc), rsp)
	}
	r := commandAuditReply{rc: binary.BigEndian.Uint32(rsp[6:10])}
	if r.rc != 0 {
		if len(rsp) != 10 {
			t.Fatalf("Send(0x%x): error response length %d: %x", uint32(cc), len(rsp), rsp)
		}
		return r
	}
	body := rsp[10:]
	if binary.BigEndian.Uint16(rsp[0:2]) == uint16(tpm2.TPMSTSessions) {
		if len(body) < 4 {
			t.Fatalf("Send(0x%x): missing parameter size", uint32(cc))
		}
		n := int(binary.BigEndian.Uint32(body[:4]))
		if n > len(body)-4 {
			t.Fatalf("Send(0x%x): parameter size %d exceeds %d", uint32(cc), n, len(body)-4)
		}
		body = body[4 : 4+n]
	}
	r.body = append([]byte(nil), body...)
	return r
}

func commandAuditList(ccs ...tpm2.TPMCC) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(ccs)))
	for _, cc := range ccs {
		out = binary.BigEndian.AppendUint32(out, uint32(cc))
	}
	return out
}

func commandAuditSetParams(alg tpm2.TPMAlgID, set, clear []tpm2.TPMCC) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(alg))
	out = append(out, commandAuditList(set...)...)
	out = append(out, commandAuditList(clear...)...)
	return out
}

func commandAuditSet(t *testing.T, s *TPM, auth tpm2.TPMHandle, alg tpm2.TPMAlgID, set, clear []tpm2.TPMCC) uint32 {
	t.Helper()
	r := commandAuditCall(t, s, tpm2.TPMCCSetCommandCodeAuditStatus, []tpm2.TPMHandle{auth}, 1, commandAuditSetParams(alg, set, clear))
	return r.rc
}

type commandAuditAttestation struct {
	counter    uint64
	alg        tpm2.TPMAlgID
	digest     []byte
	commandDig []byte
}

func commandAuditRead(t *testing.T, s *TPM, signer tpm2.TPMHandle) commandAuditAttestation {
	t.Helper()
	params := binary.BigEndian.AppendUint16(nil, 0)                         // qualifyingData
	params = binary.BigEndian.AppendUint16(params, uint16(tpm2.TPMAlgNull)) // inScheme
	r := commandAuditCall(t, s, tpm2.TPMCCGetCommandAuditDigest,
		[]tpm2.TPMHandle{tpm2.TPMRHEndorsement, signer}, 2, params)
	if r.rc != 0 {
		t.Fatalf("GetCommandAuditDigest rc=0x%x", r.rc)
	}
	if len(r.body) < 2 {
		t.Fatal("GetCommandAuditDigest response too short")
	}
	n := int(binary.BigEndian.Uint16(r.body[:2]))
	if n > len(r.body)-2 {
		t.Fatal("GetCommandAuditDigest attestation truncated")
	}
	attest := r.body[2 : 2+n]
	sig := r.body[2+n:]
	if len(sig) < 2 {
		t.Fatal("GetCommandAuditDigest missing signature")
	}
	sigAlg := tpm2.TPMAlgID(binary.BigEndian.Uint16(sig[:2]))
	if (signer == tpm2.TPMRHNull) != (sigAlg == tpm2.TPMAlgNull) {
		t.Fatalf("signer %#x produced signature algorithm %#x", uint32(signer), uint16(sigAlg))
	}
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil || at.Type != tpm2.TPMSTAttestCommandAudit || at.Magic != tpm2.TPMGeneratedValue {
		t.Fatalf("invalid attestation: %v", err)
	}
	report, err := at.Attested.CommandAudit()
	if err != nil {
		t.Fatal(err)
	}
	return commandAuditAttestation{report.AuditCounter, report.DigestAlg, report.AuditDigest.Buffer, report.CommandDigest.Buffer}
}

func commandAuditOpen(t *testing.T) *TPM {
	t.Helper()
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0,
		WithSeed([]byte("command-audit-test")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func commandAuditCapability(t *testing.T, s *TPM, property, count uint32) ([]tpm2.TPMCC, bool) {
	t.Helper()
	r := commandAuditCall(t, s, tpm2.TPMCCGetCapability, nil, 0,
		append(append(binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMCapAuditCommands)),
			binary.BigEndian.AppendUint32(nil, property)...),
			binary.BigEndian.AppendUint32(nil, count)...))
	if r.rc != 0 {
		t.Fatalf("GetCapability(AUDIT_COMMANDS) rc=0x%x", r.rc)
	}
	if len(r.body) < 9 {
		t.Fatalf("GetCapability response length %d: %x", len(r.body), r.body)
	}
	more := r.body[0] != 0
	l, err := tpm2.Unmarshal[tpm2.TPMLCC](r.body[5:])
	if err != nil {
		t.Fatal(err)
	}
	return l.CommandCodes, more
}

func TestCommandAuditLocalDefaultsAndReadback(t *testing.T) {
	s := commandAuditOpen(t)
	got := commandAuditRead(t, s, tpm2.TPMRHNull)
	initial := sha512.Sum512([]byte{0, 0, 1, 0x40})
	if got.counter != 0 || got.alg != tpm2.TPMAlgSHA512 || len(got.digest) != 0 || !bytes.Equal(got.commandDig, initial[:]) {
		t.Fatalf("defaults: %+v", got)
	}
	if codes, more := commandAuditCapability(t, s, 0, 0); len(codes) != 0 || !more {
		t.Fatalf("empty page=%v, more=%v", codes, more)
	}
}

func TestCommandAuditLocalSetReadbackAndRefusals(t *testing.T) {
	s := commandAuditOpen(t)

	if rc := commandAuditSet(t, s, tpm2.TPMRHEndorsement, tpm2.TPMAlgSHA256, nil, nil); rc != 0x184 {
		t.Fatalf("wrong provision handle rc=0x%x", rc)
	}
	if rc := commandAuditSet(t, s, tpm2.TPMRHOwner, tpm2.TPMAlgID(0xffff), nil, nil); rc != 0x1c3 {
		t.Fatalf("unsupported audit algorithm rc=0x%x", rc)
	}
	if rc := commandAuditSet(t, s, tpm2.TPMRHOwner, tpm2.TPMAlgSHA384, []tpm2.TPMCC{tpm2.TPMCCGetRandom}, nil); rc != 0x1c4 {
		t.Fatalf("hash change with set list rc=0x%x", rc)
	}
	if !s.device.commandAudit.isDefault() || len(s.startup.commandAuditDigest) != 0 {
		t.Fatal("refusal changed command audit state")
	}

	// Set is always audited, ignores unimplemented codes, and applies setList
	// before clearList.
	if rc := commandAuditSet(t, s, tpm2.TPMRHOwner, tpm2.TPMAlgNull,
		[]tpm2.TPMCC{tpm2.TPMCCGetRandom, tpm2.TPMCC(0x199), tpm2.TPMCCStirRandom},
		[]tpm2.TPMCC{tpm2.TPMCCStirRandom, tpm2.TPMCC(0x198)}); rc != 0 {
		t.Fatalf("SetCommandCodeAuditStatus rc=0x%x", rc)
	}
	codes, more := commandAuditCapability(t, s, 0, 10)
	if more || s.device.commandAudit.Counter != 1 || !slices.Equal(codes, []tpm2.TPMCC{tpm2.TPMCCSetCommandCodeAuditStatus, tpm2.TPMCCGetRandom}) {
		t.Fatalf("after set: %v counter %d", codes, s.device.commandAudit.Counter)
	}
	if page, more := commandAuditCapability(t, s, uint32(tpm2.TPMCCGetRandom)+1, 10); len(page) != 0 || more {
		t.Fatalf("paged audit capability = %v, more=%v", page, more)
	}
	if page, more := commandAuditCapability(t, s, 0, 1); len(page) != 1 || !more || page[0] != tpm2.TPMCCSetCommandCodeAuditStatus {
		t.Fatalf("small audit page = %v, more=%v", page, more)
	}

	// Changing the hash algorithm with empty lists succeeds, resets the live
	// digest to empty, and is not audited.
	before := s.device.commandAudit.Counter
	if rc := commandAuditSet(t, s, tpm2.TPMRHPlatform, tpm2.TPMAlgSHA384, nil, nil); rc != 0 {
		t.Fatalf("hash change rc=0x%x", rc)
	}
	if s.device.commandAudit.Alg != tpm2.TPMAlgSHA384 || s.device.commandAudit.Counter != before ||
		len(s.startup.commandAuditDigest) != 0 {
		t.Fatal("hash change did not reset digest without auditing itself")
	}
	got := commandAuditRead(t, s, tpm2.TPMRHNull)
	wantCmd := sha512.Sum384([]byte{0, 0, 1, 0x40, 0, 0, 1, 0x7b})
	if got.alg != tpm2.TPMAlgSHA384 || !bytes.Equal(got.commandDig, wantCmd[:]) || got.counter != before {
		t.Fatalf("after hash change: %+v", got)
	}

	// The first audited command of the new digest advances the counter.
	if r := commandAuditCall(t, s, tpm2.TPMCCGetRandom, nil, 0, []byte{0, 1}); r.rc != 0 {
		t.Fatalf("GetRandom rc=0x%x", r.rc)
	}
	if s.device.commandAudit.Counter != before+1 || len(s.startup.commandAuditDigest) != 48 {
		t.Fatal("first audited command did not advance the counter")
	}
}

func TestCommandAuditLocalLifecycleAndSignedRead(t *testing.T) {
	s := commandAuditOpen(t)
	tr := s.Transport()
	attrs := tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
		UserWithAuth: true, Restricted: true, SignEncrypt: true,
	}
	signerPub := tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256, ObjectAttributes: attrs,
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
			X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
			Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
		}),
	}
	primary, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(signerPub),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	if rc := commandAuditSet(t, s, tpm2.TPMRHOwner, tpm2.TPMAlgNull,
		[]tpm2.TPMCC{tpm2.TPMCCGetRandom, tpm2.TPMCCGetCommandAuditDigest}, nil); rc != 0 {
		t.Fatalf("Set audit list rc=0x%x", rc)
	}
	if r := commandAuditCall(t, s, tpm2.TPMCCGetRandom, nil, 0, []byte{0, 1}); r.rc != 0 {
		t.Fatalf("GetRandom rc=0x%x", r.rc)
	}
	before := commandAuditRead(t, s, tpm2.TPMRHNull)
	if before.counter == 0 || len(before.digest) != 64 {
		t.Fatalf("expected audited state before signed read: %+v", before)
	}
	// The unsigned selected read extends the digest but does not advance the
	// counter once this digest generation has begun.
	if s.device.commandAudit.Counter != before.counter {
		t.Fatalf("unsigned read changed counter: %d -> %d", before.counter, s.device.commandAudit.Counter)
	}
	// The signed read attests the current state, clears it, then includes
	// itself because Get is selected, advancing the counter for the new digest.
	signed := commandAuditRead(t, s, primary.ObjectHandle)
	if signed.counter != before.counter || s.device.commandAudit.Counter != before.counter+1 ||
		len(s.startup.commandAuditDigest) != 64 || bytes.Equal(before.digest, s.startup.commandAuditDigest) {
		t.Fatalf("report counter %d, next counter %d", signed.counter, s.device.commandAudit.Counter)
	}
	// Remove Get from the set; Set itself is audited, then a signed read is not
	// selected and clears the digest without changing the counter.
	if rc := commandAuditSet(t, s, tpm2.TPMRHOwner, tpm2.TPMAlgNull,
		nil, []tpm2.TPMCC{tpm2.TPMCCGetCommandAuditDigest}); rc != 0 {
		t.Fatalf("clear Get from audit list rc=0x%x", rc)
	}
	clearedBefore := commandAuditRead(t, s, tpm2.TPMRHNull)
	commandAuditRead(t, s, primary.ObjectHandle)
	after := commandAuditRead(t, s, tpm2.TPMRHNull)
	if len(after.digest) != 0 || after.counter != clearedBefore.counter {
		t.Fatalf("after signed read: %+v", after)
	}

	// Only Reset clears STATE_RESET_DATA. Exercise real commands between starts.
	if _, err := (tpm2.GetRandom{BytesRequested: 1}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	saved := commandAuditRead(t, s, tpm2.TPMRHNull)
	if saved.counter != after.counter+1 || len(saved.digest) != 64 {
		t.Fatal("missing next audit sequence")
	}
	if _, err := (tpm2.Shutdown{ShutdownType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUState}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if got := commandAuditRead(t, s, tpm2.TPMRHNull); !bytes.Equal(got.digest, saved.digest) {
		t.Fatal("resume changed digest")
	}
	if err := s.Restart(); err != nil {
		t.Fatal(err)
	}
	if got := commandAuditRead(t, s, tpm2.TPMRHNull); !bytes.Equal(got.digest, saved.digest) {
		t.Fatal("restart changed digest")
	}
	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := commandAuditRead(t, s, tpm2.TPMRHNull); len(got.digest) != 0 || got.counter != saved.counter {
		t.Fatalf("reset report: %+v", got)
	}
}

func TestCommandAuditLocalClear(t *testing.T) {
	s := commandAuditOpen(t)
	if rc := commandAuditSet(t, s, tpm2.TPMRHOwner, tpm2.TPMAlgNull, []tpm2.TPMCC{tpm2.TPMCCReadClock}, nil); rc != 0 {
		t.Fatalf("enable audit: %#x", rc)
	}
	before := commandAuditRead(t, s, tpm2.TPMRHNull)
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(s.Transport()); err != nil {
		t.Fatal(err)
	}
	after := commandAuditRead(t, s, tpm2.TPMRHNull)
	if before.counter != 1 || after.counter != 0 || len(before.digest) == 0 || !bytes.Equal(before.digest, after.digest) || !bytes.Equal(before.commandDig, after.commandDig) {
		t.Fatalf("Clear: before %+v, after %+v", before, after)
	}
}

func TestCommandAuditLocalPersistence(t *testing.T) {
	s := commandAuditOpen(t)
	if rc := commandAuditSet(t, s, tpm2.TPMRHOwner, tpm2.TPMAlgNull,
		[]tpm2.TPMCC{tpm2.TPMCCGetRandom, tpm2.TPMCCStirRandom}, nil); rc != 0 {
		t.Fatalf("Set rc=0x%x", rc)
	}
	if r := commandAuditCall(t, s, tpm2.TPMCCGetRandom, nil, 0, []byte{0, 1}); r.rc != 0 {
		t.Fatalf("GetRandom rc=0x%x", r.rc)
	}
	counter := s.device.commandAudit.Counter
	stateImage, err := s.State()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0,
		WithSeed([]byte("command-audit-test")), WithState(stateImage))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer reopened.Close()
	got := commandAuditRead(t, reopened, tpm2.TPMRHNull)
	codes, more := commandAuditCapability(t, reopened, 0, 10)
	if more || got.counter != counter || got.alg != tpm2.TPMAlgSHA512 || len(got.digest) != 0 || !slices.Equal(codes, []tpm2.TPMCC{tpm2.TPMCCSetCommandCodeAuditStatus, tpm2.TPMCCStirRandom, tpm2.TPMCCGetRandom}) {
		t.Fatalf("reopened audit %+v codes %v", got, codes)
	}
	if e, err := Open(WithState(stateImage)); !errors.Is(err, ErrState) {
		if e != nil {
			e.Close()
		}
		t.Fatalf("enrollment accepted platform audit state: %v", err)
	}
	for _, change := range []func(*image){
		func(i *image) { i.Version = authorityImageVersion },
		func(i *image) { i.CommandAudit = nil },
		func(i *image) { i.CommandAudit.Alg = 0xffff },
		func(i *image) { i.CommandAudit.Commands = i.CommandAudit.Commands[1:] },
		func(i *image) { i.CommandAudit.Commands[1] = tpm2.TPMCCShutdown },
		func(i *image) { i.CommandAudit.Commands[1] = i.CommandAudit.Commands[0] },
	} {
		i, err := decodeImage(stateImage)
		if err != nil {
			t.Fatal(err)
		}
		change(i)
		data, err := stateimage.Encode(i)
		if err != nil {
			t.Fatal(err)
		}
		other, err := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).With(WithState(data)).Open()
		if other != nil {
			other.Close()
		}
		if !errors.Is(err, ErrState) {
			t.Fatalf("bad audit state: %v", err)
		}
	}
}
