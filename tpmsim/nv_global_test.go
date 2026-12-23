package tpmsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func nvGlobalCall(t *testing.T, s *TPM, auth tpm2.TPMHandle, params []byte) uint32 {
	t.Helper()
	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(auth))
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
	binary.BigEndian.PutUint32(cmd[6:10], uint32(tpm2.TPMCCNVGlobalWriteLock))
	copy(cmd[10:], body)
	rsp, err := s.Transport().Send(cmd)
	if err != nil {
		t.Fatalf("Send(NV_GlobalWriteLock): %v", err)
	}
	if len(rsp) < 10 {
		t.Fatalf("NV_GlobalWriteLock short response: %x", rsp)
	}
	return binary.BigEndian.Uint32(rsp[6:10])
}

func defineNVGlobalIndex(t *testing.T, s *TPM, auth, idx tpm2.TPMHandle, attrs tpm2.TPMANV, size uint16) (*nvArea, tpm2.NamedHandle) {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex:    tpm2.TPMIRHNVIndex(idx),
		NameAlg:    tpm2.TPMAlgSHA256,
		Attributes: attrs,
		DataSize:   size,
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: auth,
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

func nvGlobalTraceEffects(t *testing.T, s *TPM) []uint32 {
	t.Helper()
	rec := nvStoreTestLast(t, s)
	var locked []uint32
	for _, e := range rec.Effects {
		if e.Kind != inspect.EffectNVWriteLocked {
			t.Fatalf("unexpected effect %q", e.Kind)
		}
		locked = append(locked, e.NVIndex)
	}
	return locked
}

func TestNVGlobalWriteLockLocksAndTraces(t *testing.T) {
	for _, tc := range []struct {
		name string
		auth tpm2.TPMHandle
	}{
		{"owner", tpm2.TPMRHOwner},
		{"platform", tpm2.TPMRHPlatform},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := nvStoreTestOpen(t, true, "nv-global-"+tc.name, nil)
			const (
				platformIdx = tpm2.TPMHandle(0x01500501)
				plainIdx    = tpm2.TPMHandle(0x01500502)
				ownerIdx    = tpm2.TPMHandle(0x01500503)
				laterIdx    = tpm2.TPMHandle(0x01500504)
			)
			owner, ownerNamed := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, ownerIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			platform, platformNamed := defineNVGlobalIndex(t, s, tpm2.TPMRHPlatform, platformIdx, tpm2.TPMANV{
				PlatformCreate: true, PPRead: true, PPWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			plain, _ := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, plainIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, NoDA: true,
			}, 8)
			if err := nvLockWriteData(t, s, ownerNamed, tpm2.TPMRHOwner, []byte("owner001"), 0); err != nil {
				t.Fatalf("owner NV_Write: %v", err)
			}
			if err := nvLockWriteData(t, s, platformNamed, tpm2.TPMRHPlatform, []byte("plat0001"), 0); err != nil {
				t.Fatalf("platform NV_Write: %v", err)
			}
			ownerBefore := nvStoreTestNamed(t, s, ownerIdx)
			platformBefore := nvStoreTestNamed(t, s, platformIdx)

			if rc := nvGlobalCall(t, s, tc.auth, nil); rc != 0 {
				t.Fatalf("NV_GlobalWriteLock: rc=0x%x", rc)
			}
			if !owner.Public.Attributes.WriteLocked || !platform.Public.Attributes.WriteLocked {
				t.Fatalf("global lock missed a GLOBALLOCK index: owner=%v platform=%v",
					owner.Public.Attributes.WriteLocked, platform.Public.Attributes.WriteLocked)
			}
			if plain.Public.Attributes.WriteLocked {
				t.Fatal("global lock changed an index without GLOBALLOCK")
			}
			if got, want := nvGlobalTraceEffects(t, s), []uint32{uint32(platformIdx), uint32(ownerIdx)}; !slices.Equal(got, want) {
				t.Fatalf("lock trace order = %#x, want %#x", got, want)
			}
			ownerNamed = nvStoreTestNamed(t, s, ownerIdx)
			platformNamed = nvStoreTestNamed(t, s, platformIdx)
			if bytes.Equal(ownerNamed.Name.Buffer, ownerBefore.Name.Buffer) || bytes.Equal(platformNamed.Name.Buffer, platformBefore.Name.Buffer) {
				t.Fatal("global write lock did not change the locked Names")
			}
			for _, locked := range []struct {
				named tpm2.NamedHandle
				auth  tpm2.TPMHandle
				data  string
			}{
				{ownerNamed, tpm2.TPMRHOwner, "owner001"},
				{platformNamed, tpm2.TPMRHPlatform, "plat0001"},
			} {
				if got, err := nvLockReadData(t, s, locked.named, locked.auth, 8); err != nil || string(got) != locked.data {
					t.Fatalf("read of locked index 0x%x = %q, %v; want %q", uint32(locked.named.Handle), got, err, locked.data)
				}
				if err := nvLockWriteData(t, s, locked.named, locked.auth, []byte("blocked!"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
					t.Fatalf("write of locked index 0x%x: %v, want TPM_RC_NV_LOCKED", uint32(locked.named.Handle), err)
				}
			}
			plainNamed := nvStoreTestNamed(t, s, plainIdx)
			if err := nvLockWriteData(t, s, plainNamed, tpm2.TPMRHOwner, []byte("plainok!"), 0); err != nil {
				t.Fatalf("write to non-global index: %v", err)
			}
			if got, err := nvLockReadData(t, s, nvStoreTestNamed(t, s, plainIdx), tpm2.TPMRHOwner, 8); err != nil || string(got) != "plainok!" {
				t.Fatalf("read of non-global index = %q, %v", got, err)
			}

			// Repeating the command changes nothing and traces nothing.
			ownerName := ownerNamed.Name.Buffer
			if rc := nvGlobalCall(t, s, tc.auth, nil); rc != 0 {
				t.Fatalf("repeated NV_GlobalWriteLock: rc=0x%x", rc)
			}
			if got := nvGlobalTraceEffects(t, s); len(got) != 0 {
				t.Fatalf("repeated global lock traced %#x", got)
			}
			if got := nvStoreTestNamed(t, s, ownerIdx).Name.Buffer; !bytes.Equal(got, ownerName) {
				t.Fatal("repeated global lock changed the locked Name")
			}

			// An index defined later is unaffected until the next global lock.
			later, laterNamed := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, laterIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			if later.Public.Attributes.WriteLocked {
				t.Fatal("new definition inherited the previous global lock")
			}
			if err := nvLockWriteData(t, s, laterNamed, tpm2.TPMRHOwner, []byte("laterok!"), 0); err != nil {
				t.Fatalf("write to later definition: %v", err)
			}
			if rc := nvGlobalCall(t, s, tc.auth, nil); rc != 0 {
				t.Fatalf("NV_GlobalWriteLock for later index: rc=0x%x", rc)
			}
			if !later.Public.Attributes.WriteLocked {
				t.Fatal("later GLOBALLOCK index was not locked")
			}
			if got, want := nvGlobalTraceEffects(t, s), []uint32{uint32(laterIdx)}; !slices.Equal(got, want) {
				t.Fatalf("later lock trace = %#x, want %#x", got, want)
			}
			if err := nvLockWriteData(t, s, nvStoreTestNamed(t, s, laterIdx), tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Fatalf("write after later lock: %v, want TPM_RC_NV_LOCKED", err)
			}
		})
	}
}

func TestNVGlobalWriteLockRefusalsAndFault(t *testing.T) {
	s := nvStoreTestOpen(t, true, "nv-global-refusals", nil)
	const idx = tpm2.TPMHandle(0x01500511)
	n, named := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, idx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, GlobalLock: true, NoDA: true,
	}, 8)
	if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("before01"), 0); err != nil {
		t.Fatalf("NV_Write: %v", err)
	}
	named = nvStoreTestNamed(t, s, idx)
	wantValueAtHandle1 := nvLockRawHandleErr(tpm2.TPMRCValue, 1)
	for _, tc := range []struct {
		name   string
		auth   tpm2.TPMHandle
		params []byte
		want   uint32
	}{
		{"endorsement", tpm2.TPMRHEndorsement, nil, wantValueAtHandle1},
		{"lockout", tpm2.TPMRHLockout, nil, wantValueAtHandle1},
		{"platform-nv", tpm2.TPMRHPlatformNV, nil, wantValueAtHandle1},
		{"trailing", tpm2.TPMRHOwner, []byte{0}, uint32(tpm2.TPMRCSize)},
	} {
		if rc := nvGlobalCall(t, s, tc.auth, tc.params); rc != tc.want {
			t.Errorf("%s: rc=0x%x, want 0x%x", tc.name, rc, tc.want)
		}
		if n.Public.Attributes.WriteLocked {
			t.Fatalf("%s: refused command changed WRITELOCKED", tc.name)
		}
		if got, err := nvLockReadData(t, s, nvStoreTestNamed(t, s, idx), tpm2.TPMRHOwner, 8); err != nil || string(got) != "before01" {
			t.Fatalf("%s: data after refusal = %q, %v", tc.name, got, err)
		}
	}
	if got := nvGlobalTraceEffects(t, s); len(got) != 0 {
		t.Fatalf("refusals traced lock effects %#x", got)
	}

	seen := false
	remove := s.Inject(Fault{
		Kind:  FaultNVUnavailable,
		Times: 1,
		Match: func(r Request) bool {
			seen = true
			return r.Command == tpm2.TPMCCNVGlobalWriteLock && r.NVIndex == 0 &&
				len(r.Handles) == 1 && r.Handles[0] == tpm2.TPMRHOwner
		},
	})
	if rc := nvGlobalCall(t, s, tpm2.TPMRHOwner, nil); rc != uint32(tpm2.TPMRCNVUnavailable) {
		t.Fatalf("NV fault: rc=0x%x, want 0x%x", rc, uint32(tpm2.TPMRCNVUnavailable))
	}
	remove()
	if !seen || n.Public.Attributes.WriteLocked {
		t.Fatalf("NV fault seen=%v writeLocked=%v", seen, n.Public.Attributes.WriteLocked)
	}
	if rc := nvGlobalCall(t, s, tpm2.TPMRHOwner, nil); rc != 0 {
		t.Fatalf("NV_GlobalWriteLock after refusals: rc=0x%x", rc)
	}
	if !n.Public.Attributes.WriteLocked {
		t.Fatal("successful call after refusals did not lock the index")
	}
	if err := nvLockWriteData(t, s, nvStoreTestNamed(t, s, idx), tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
		t.Fatalf("write after successful lock: %v, want TPM_RC_NV_LOCKED", err)
	}
}

func TestNVGlobalWriteLockLifecycle(t *testing.T) {
	for _, tc := range []struct {
		name  string
		start func(*TPM) error
	}{
		{"Reset", (*TPM).Reset},
		{"Restart", (*TPM).Restart},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openNVLockTPM(t)
			const (
				tempIdx         = tpm2.TPMHandle(0x01500521)
				defUnwrittenIdx = tpm2.TPMHandle(0x01500522)
				defWrittenIdx   = tpm2.TPMHandle(0x01500523)
				indUnwrittenIdx = tpm2.TPMHandle(0x01500524)
				indWrittenIdx   = tpm2.TPMHandle(0x01500525)
				platformIdx     = tpm2.TPMHandle(0x01500526)
				plainIdx        = tpm2.TPMHandle(0x01500527)
			)
			temp, tempNamed := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, tempIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			defUnwritten, _ := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, defUnwrittenIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, GlobalLock: true, WriteDefine: true, NoDA: true,
			}, 8)
			defWritten, defWrittenNamed := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, defWrittenIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, GlobalLock: true, WriteDefine: true, NoDA: true,
			}, 8)
			indUnwritten, _ := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, indUnwrittenIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, WriteDefine: true, NoDA: true,
			}, 8)
			indWritten, indWrittenNamed := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, indWrittenIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, WriteDefine: true, NoDA: true,
			}, 8)
			platform, platformNamed := defineNVGlobalIndex(t, s, tpm2.TPMRHPlatform, platformIdx, tpm2.TPMANV{
				PlatformCreate: true, PPRead: true, PPWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			plain, _ := defineNVGlobalIndex(t, s, tpm2.TPMRHOwner, plainIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, NoDA: true,
			}, 8)
			if err := nvLockWriteData(t, s, tempNamed, tpm2.TPMRHOwner, []byte("tempold!"), 0); err != nil {
				t.Fatalf("temp NV_Write: %v", err)
			}
			if err := nvLockWriteData(t, s, defWrittenNamed, tpm2.TPMRHOwner, []byte("defold!!"), 0); err != nil {
				t.Fatalf("defined written NV_Write: %v", err)
			}
			if err := nvLockWriteData(t, s, indWrittenNamed, tpm2.TPMRHOwner, []byte("indold!!"), 0); err != nil {
				t.Fatalf("individual written NV_Write: %v", err)
			}
			if err := nvLockWriteData(t, s, platformNamed, tpm2.TPMRHPlatform, []byte("platold!"), 0); err != nil {
				t.Fatalf("platform NV_Write: %v", err)
			}
			for _, idx := range []tpm2.TPMHandle{indUnwrittenIdx, indWrittenIdx} {
				if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, idx); rc != 0 {
					t.Fatalf("NV_WriteLock(0x%x): rc=0x%x", uint32(idx), rc)
				}
			}
			if rc := nvGlobalCall(t, s, tpm2.TPMRHOwner, nil); rc != 0 {
				t.Fatalf("NV_GlobalWriteLock: rc=0x%x", rc)
			}
			for _, n := range []*nvArea{temp, defUnwritten, defWritten, indUnwritten, indWritten, platform} {
				if !n.Public.Attributes.WriteLocked {
					t.Fatalf("index 0x%x was not locked before %s", uint32(n.Index), tc.name)
				}
			}
			if plain.Public.Attributes.WriteLocked {
				t.Fatal("non-global index locked before startup")
			}
			if err := nvLockWriteData(t, s, nvStoreTestNamed(t, s, defWrittenIdx), tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Fatalf("pre-startup write: %v, want TPM_RC_NV_LOCKED", err)
			}

			if err := tc.start(s); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			for _, n := range []struct {
				area   *nvArea
				locked bool
			}{
				{temp, false},
				{defUnwritten, false},
				{defWritten, true},
				{indUnwritten, false},
				{indWritten, true},
				{platform, false},
				{plain, false},
			} {
				if got := n.area.Public.Attributes.WriteLocked; got != n.locked {
					t.Errorf("after %s index 0x%x WriteLocked=%v, want %v", tc.name, uint32(n.area.Index), got, n.locked)
				}
			}

			for _, write := range []struct {
				idx  tpm2.TPMHandle
				auth tpm2.TPMHandle
				data string
			}{
				{tempIdx, tpm2.TPMRHOwner, "tempnew!"},
				{defUnwrittenIdx, tpm2.TPMRHOwner, "defnew!!"},
				{indUnwrittenIdx, tpm2.TPMRHOwner, "indnew!!"},
				{platformIdx, tpm2.TPMRHPlatform, "platnew!"},
				{plainIdx, tpm2.TPMRHOwner, "plainnew"},
			} {
				named := nvStoreTestNamed(t, s, write.idx)
				if err := nvLockWriteData(t, s, named, write.auth, []byte(write.data), 0); err != nil {
					t.Errorf("after %s write 0x%x: %v", tc.name, uint32(write.idx), err)
					continue
				}
				if got, err := nvLockReadData(t, s, nvStoreTestNamed(t, s, write.idx), write.auth, 8); err != nil || string(got) != write.data {
					t.Errorf("after %s read 0x%x = %q, %v; want %q", tc.name, uint32(write.idx), got, err, write.data)
				}
			}
			for _, locked := range []struct {
				idx  tpm2.TPMHandle
				data string
			}{
				{defWrittenIdx, "defold!!"},
				{indWrittenIdx, "indold!!"},
			} {
				named := nvStoreTestNamed(t, s, locked.idx)
				if err := nvLockWriteData(t, s, named, tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
					t.Errorf("after %s write 0x%x: %v, want TPM_RC_NV_LOCKED", tc.name, uint32(locked.idx), err)
				}
				if got, err := nvLockReadData(t, s, named, tpm2.TPMRHOwner, 8); err != nil || string(got) != locked.data {
					t.Errorf("after %s read 0x%x = %q, %v; want %q", tc.name, uint32(locked.idx), got, err, locked.data)
				}
			}
		})
	}
}
