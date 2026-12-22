package tpmsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func openNVLockTPM(t *testing.T) *TPM {
	t.Helper()
	s, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0, WithSeed([]byte("nv-lock-test")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func defineNVLockIndex(t *testing.T, s *TPM, idx tpm2.TPMHandle, attrs tpm2.TPMANV, size uint16) (*nvArea, tpm2.NamedHandle) {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		Attributes: attrs,
		DataSize:   size,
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
	n := s.device.nv.lookup(idx)
	if n == nil {
		t.Fatalf("defined NV index 0x%x is missing", uint32(idx))
	}
	return n, tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
}

// nvLockCall sends a two-handle lock command with a password authorization.
func nvLockCall(t *testing.T, s *TPM, cc tpm2.TPMCC, auth, idx tpm2.TPMHandle) uint32 {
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
	return binary.BigEndian.Uint32(rsp[6:10])
}

func nvLockReadData(t *testing.T, s *TPM, named tpm2.NamedHandle, auth tpm2.TPMHandle, size uint16) ([]byte, error) {
	t.Helper()
	cmd := tpm2.NVRead{AuthHandle: auth, NVIndex: named, Size: size}
	if auth == named.Handle {
		cmd.AuthHandle = named
	}
	r, err := cmd.Execute(s.Transport())
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), r.Data.Buffer...), nil
}

func nvLockWriteData(t *testing.T, s *TPM, named tpm2.NamedHandle, auth tpm2.TPMHandle, data []byte, offset uint16) error {
	t.Helper()
	cmd := tpm2.NVWrite{
		AuthHandle: auth, NVIndex: named,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: data}, Offset: offset,
	}
	if auth == named.Handle {
		cmd.AuthHandle = named
	}
	_, err := cmd.Execute(s.Transport())
	return err
}

func nvLockRawHandleErr(code tpm2.TPMRC, n int) uint32 {
	return uint32(code) | uint32(n<<8)
}

func TestNVLockReadAndWriteTemporary(t *testing.T) {
	s := openNVLockTPM(t)
	idx := tpm2.TPMHandle(0x01500201)
	n, named := defineNVLockIndex(t, s, idx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true,
		ReadSTClear: true, WriteSTClear: true, NoDA: true,
	}, 8)

	// An uninitialized index may be read locked; locking it denies NV_Read
	// with NV_LOCKED before the uninitialized check.
	if rc := nvLockCall(t, s, tpm2.TPMCCNVReadLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("NV_ReadLock on unwritten index: rc=0x%x", rc)
	}
	if !n.Public.Attributes.ReadLocked || n.Written || n.Public.Attributes.Written {
		t.Fatalf("after read lock: attrs=%+v written=%v/%v", n.Public.Attributes, n.Written, n.Public.Attributes.Written)
	}
	if _, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 1); !errors.Is(err, tpm2.TPMRCNVLocked) {
		t.Fatalf("read of read-locked index: %v, want TPM_RC_NV_LOCKED", err)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVReadLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("repeated NV_ReadLock: rc=0x%x", rc)
	}

	// A clear startup releases the temporary read lock.
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if _, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 1); !errors.Is(err, tpm2.TPMRCNVUninitialized) {
		t.Fatalf("read after unlock and reset: %v, want TPM_RC_NV_UNINITIALIZED", err)
	}
	if n.Public.Attributes.ReadLocked {
		t.Fatal("READ_STCLEAR lock survived Reset")
	}

	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("hello"), 0); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	if got, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 5); err != nil || string(got) != "hello" {
		t.Fatalf("NV_Read = %q, %v; want hello", got, err)
	}

	// A write lock denies writes, is idempotent, and does not block reads.
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("NV_WriteLock: rc=0x%x", rc)
	}
	if !n.Public.Attributes.WriteLocked {
		t.Fatal("WRITELOCKED is not set")
	}
	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
		t.Fatalf("write of write-locked index: %v, want TPM_RC_NV_LOCKED", err)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("repeated NV_WriteLock: rc=0x%x", rc)
	}
	if got, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 5); err != nil || string(got) != "hello" {
		t.Fatalf("read of write-locked index = %q, %v; want hello", got, err)
	}

	// A clear startup also releases the temporary write lock.
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("world"), 0); err != nil {
		t.Fatalf("NV_Write after unlock: %v", err)
	}
	if n.Public.Attributes.WriteLocked {
		t.Fatal("WRITE_STCLEAR lock survived Reset")
	}
	if got, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 5); err != nil || string(got) != "world" {
		t.Fatalf("NV_Read after unlock = %q, %v; want world", got, err)
	}
}

func TestNVLockValidationAndAuthorization(t *testing.T) {
	s := openNVLockTPM(t)
	missing := tpm2.TPMHandle(0x015002fe)
	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCNVReadLock, tpm2.TPMCCNVWriteLock} {
		if rc, want := nvLockCall(t, s, cc, tpm2.TPMRHOwner, missing), nvLockRawHandleErr(tpm2.TPMRCHandle, 2); rc != want {
			t.Errorf("missing index cc=0x%x: rc=0x%x, want 0x%x", uint32(cc), rc, want)
		}
	}

	// Neither lock attribute: both commands refuse with TPM_RC_ATTRIBUTES on
	// the index handle (handle 2).
	noLock := tpm2.TPMHandle(0x01500210)
	nNoLock, _ := defineNVLockIndex(t, s, noLock, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, NoDA: true,
	}, 4)
	wantAttrs := nvLockRawHandleErr(tpm2.TPMRCAttributes, 2)
	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCNVReadLock, tpm2.TPMCCNVWriteLock} {
		if rc := nvLockCall(t, s, cc, tpm2.TPMRHOwner, noLock); rc != wantAttrs {
			t.Errorf("unlockable index cc=0x%x: rc=0x%x, want 0x%x", uint32(cc), rc, wantAttrs)
		}
	}
	if nNoLock.Public.Attributes.ReadLocked || nNoLock.Public.Attributes.WriteLocked {
		t.Fatal("refused lock changed lock attributes")
	}

	// READ_STCLEAR alone allows only read lock; WRITE_DEFINE alone allows only
	// write lock.
	readable := tpm2.TPMHandle(0x01500211)
	nReadable, _ := defineNVLockIndex(t, s, readable, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, ReadSTClear: true, NoDA: true,
	}, 4)
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, readable); rc != wantAttrs {
		t.Fatalf("WriteLock without write lock attribute: rc=0x%x, want 0x%x", rc, wantAttrs)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVReadLock, tpm2.TPMRHOwner, readable); rc != 0 {
		t.Fatalf("ReadLock with READ_STCLEAR: rc=0x%x", rc)
	}
	if !nReadable.Public.Attributes.ReadLocked {
		t.Fatal("READLOCKED is not set")
	}

	writable := tpm2.TPMHandle(0x01500212)
	_, _ = defineNVLockIndex(t, s, writable, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, WriteDefine: true, NoDA: true,
	}, 4)
	if rc := nvLockCall(t, s, tpm2.TPMCCNVReadLock, tpm2.TPMRHOwner, writable); rc != wantAttrs {
		t.Fatalf("ReadLock without READ_STCLEAR: rc=0x%x, want 0x%x", rc, wantAttrs)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, writable); rc != 0 {
		t.Fatalf("WriteLock with WRITE_DEFINE: rc=0x%x", rc)
	}

	// Authorization is checked before attributes; a valid auth handle then
	// locks. A locked index reports NV_LOCKED before permission.
	authOnly := tpm2.TPMHandle(0x01500213)
	_, named := defineNVLockIndex(t, s, authOnly, tpm2.TPMANV{
		AuthRead: true, AuthWrite: true, ReadSTClear: true, WriteSTClear: true, NoDA: true,
	}, 4)
	wantAuth := uint32(tpm2.TPMRCNVAuthorization)
	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCNVReadLock, tpm2.TPMCCNVWriteLock} {
		if rc := nvLockCall(t, s, cc, tpm2.TPMRHOwner, authOnly); rc != wantAuth {
			t.Errorf("unauthorized lock cc=0x%x: rc=0x%x, want 0x%x", uint32(cc), rc, wantAuth)
		}
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVReadLock, authOnly, authOnly); rc != 0 {
		t.Fatalf("index-authorized ReadLock: rc=0x%x", rc)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, authOnly, authOnly); rc != 0 {
		t.Fatalf("index-authorized WriteLock: rc=0x%x", rc)
	}
	if _, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 1); !errors.Is(err, tpm2.TPMRCNVLocked) {
		t.Fatalf("unauthorized read of locked index: %v, want TPM_RC_NV_LOCKED", err)
	}
	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
		t.Fatalf("unauthorized write of locked index: %v, want TPM_RC_NV_LOCKED", err)
	}
}

func TestNVLockClearSTClearResetsDataAndWritten(t *testing.T) {
	s := openNVLockTPM(t)
	idx := tpm2.TPMHandle(0x01500220)
	n, named := defineNVLockIndex(t, s, idx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, ReadSTClear: true, WriteSTClear: true,
		ClearSTClear: true, NoDA: true,
	}, 8)
	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("abcdefgh"), 0); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVReadLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("NV_ReadLock: rc=0x%x", rc)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("NV_WriteLock: rc=0x%x", rc)
	}

	checkCleared := func(when string) {
		t.Helper()
		if _, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 1); !errors.Is(err, tpm2.TPMRCNVUninitialized) {
			t.Fatalf("%s: read = %v, want TPM_RC_NV_UNINITIALIZED", when, err)
		}
		if n.Written || n.Public.Attributes.Written {
			t.Fatalf("%s: Written survived: %v/%v", when, n.Written, n.Public.Attributes.Written)
		}
		if n.Public.Attributes.ReadLocked || n.Public.Attributes.WriteLocked {
			t.Fatalf("%s: temporary locks survived: %+v", when, n.Public.Attributes)
		}
		if !bytes.Equal(n.Data, make([]byte, 8)) {
			t.Fatalf("%s: data = %x, want zeroed", when, n.Data)
		}
	}

	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	checkCleared("Reset")

	// Writing only one byte proves the old data bytes are zero, not merely
	// hidden by the Written flag.
	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("Z"), 0); err != nil {
		t.Fatalf("NV_Write after clear: %v", err)
	}
	if got, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 8); err != nil || string(got) != "Z\x00\x00\x00\x00\x00\x00\x00" {
		t.Fatalf("read after partial write = %q, %v", got, err)
	}

	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	checkCleared("Restart")
}

func TestNVLockWriteDefinePersists(t *testing.T) {
	s := openNVLockTPM(t)
	idx := tpm2.TPMHandle(0x01500230)
	n, named := defineNVLockIndex(t, s, idx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, WriteDefine: true, NoDA: true,
	}, 8)
	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("defined!"), 0); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("NV_WriteLock: rc=0x%x", rc)
	}
	if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, idx); rc != 0 {
		t.Fatalf("repeated NV_WriteLock: rc=0x%x", rc)
	}

	checkLocked := func(when string, tpm *TPM, target tpm2.NamedHandle) {
		t.Helper()
		if err := nvLockWriteData(t, tpm, target, tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
			t.Fatalf("%s: write = %v, want TPM_RC_NV_LOCKED", when, err)
		}
		if got, err := nvLockReadData(t, tpm, target, tpm2.TPMRHOwner, 8); err != nil || string(got) != "defined!" {
			t.Fatalf("%s: read = %q, %v", when, got, err)
		}
	}
	checkLocked("initial", s, named)

	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if !n.Public.Attributes.WriteLocked {
		t.Fatal("WRITE_DEFINE lock cleared by Reset")
	}
	checkLocked("Reset", s, named)

	if err := s.Restart(); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if !n.Public.Attributes.WriteLocked {
		t.Fatal("WRITE_DEFINE lock cleared by Restart")
	}
	checkLocked("Restart", s, named)

	img, err := s.State()
	if err != nil {
		t.Fatalf("State: %v", err)
	}
	re, err := openWithProfile(DefaultProfile().WithPlatformCommands(), false, 0, WithSeed([]byte("nv-lock-reopen")), WithState(img))
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = re.Close() })
	reNamed := tpm2.NamedHandle{Handle: idx, Name: named.Name}
	if !re.device.nv.lookup(idx).Public.Attributes.WriteLocked {
		t.Fatal("WRITE_DEFINE lock lost across state image")
	}
	checkLocked("reopen", re, reNamed)
}
