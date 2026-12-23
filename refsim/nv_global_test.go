package refsim

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm-tools/simulator"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func nvGlobalCall(t *testing.T, tr transport.TPM, auth tpm2.TPMHandle, params []byte) tpm2.TPMRC {
	t.Helper()
	return authResult(t, tr, tpm2.TPMCCNVGlobalWriteLock,
		[]tpm2.TPMHandle{auth},
		[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}},
		params)
}

func nvGlobalDefine(t *testing.T, tr transport.TPM, auth, idx tpm2.TPMHandle, attrs tpm2.TPMANV, size uint16) {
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
	}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
}

func nvGlobalNamed(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle) tpm2.NamedHandle {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
}

func nvGlobalPublic(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle) tpm2.TPMSNVPublic {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	pub, err := rsp.NVPublic.Contents()
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x) public area: %v", uint32(idx), err)
	}
	return *pub
}

func nvGlobalWrite(t *testing.T, tr transport.TPM, idx, auth tpm2.TPMHandle, data []byte, offset uint16) error {
	t.Helper()
	_, err := (tpm2.NVWrite{
		AuthHandle: auth,
		NVIndex:    nvGlobalNamed(t, tr, idx),
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data},
		Offset:     offset,
	}).Execute(tr)
	return err
}

func nvGlobalRead(t *testing.T, tr transport.TPM, idx, auth tpm2.TPMHandle, size uint16) []byte {
	t.Helper()
	rsp, err := (tpm2.NVRead{
		AuthHandle: auth,
		NVIndex:    nvGlobalNamed(t, tr, idx),
		Size:       size,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read(0x%x): %v", uint32(idx), err)
	}
	return rsp.Data.Buffer
}

func TestNVGlobalWriteLock(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const (
				ownerIdx    = tpm2.TPMHandle(0x01500601)
				platformIdx = tpm2.TPMHandle(0x01500602)
				plainIdx    = tpm2.TPMHandle(0x01500603)
				laterIdx    = tpm2.TPMHandle(0x01500604)
			)
			nvGlobalDefine(t, tr, tpm2.TPMRHOwner, ownerIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			nvGlobalDefine(t, tr, tpm2.TPMRHPlatform, platformIdx, tpm2.TPMANV{
				PlatformCreate: true, PPRead: true, PPWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			nvGlobalDefine(t, tr, tpm2.TPMRHOwner, plainIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, NoDA: true,
			}, 8)
			if err := nvGlobalWrite(t, tr, ownerIdx, tpm2.TPMRHOwner, []byte("owner001"), 0); err != nil {
				t.Fatalf("owner NV_Write: %v", err)
			}
			if err := nvGlobalWrite(t, tr, platformIdx, tpm2.TPMRHPlatform, []byte("plat0001"), 0); err != nil {
				t.Fatalf("platform NV_Write: %v", err)
			}

			wantValueAtHandle1 := uint32(tpm2.TPMRCValue) | (1 << 8)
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
				if rc := uint32(nvGlobalCall(t, tr, tc.auth, tc.params)); rc != tc.want {
					t.Errorf("%s: rc=0x%x, want 0x%x", tc.name, rc, tc.want)
				}
				if nvGlobalPublic(t, tr, ownerIdx).Attributes.WriteLocked ||
					nvGlobalPublic(t, tr, platformIdx).Attributes.WriteLocked {
					t.Fatalf("%s: refused call changed WRITELOCKED", tc.name)
				}
			}
			if got := nvGlobalRead(t, tr, ownerIdx, tpm2.TPMRHOwner, 8); !bytes.Equal(got, []byte("owner001")) {
				t.Fatalf("owner data after refusals = %q", got)
			}
			if err := nvGlobalWrite(t, tr, ownerIdx, tpm2.TPMRHOwner, []byte("owner002"), 0); err != nil {
				t.Fatalf("owner write after refusals: %v", err)
			}
			if got := nvGlobalRead(t, tr, ownerIdx, tpm2.TPMRHOwner, 8); !bytes.Equal(got, []byte("owner002")) {
				t.Fatalf("owner data after post-refusal write = %q", got)
			}

			ownerName := bytes.Clone(nvGlobalNamed(t, tr, ownerIdx).Name.Buffer)
			platformName := bytes.Clone(nvGlobalNamed(t, tr, platformIdx).Name.Buffer)
			if rc := nvGlobalCall(t, tr, tpm2.TPMRHOwner, nil); rc != 0 {
				t.Fatalf("NV_GlobalWriteLock: %v", rc)
			}
			for _, idx := range []tpm2.TPMHandle{ownerIdx, platformIdx} {
				pub := nvGlobalPublic(t, tr, idx)
				if !pub.Attributes.WriteLocked || !pub.Attributes.Written {
					t.Errorf("index 0x%x after global lock: %+v", uint32(idx), pub.Attributes)
				}
			}
			if nvGlobalPublic(t, tr, plainIdx).Attributes.WriteLocked {
				t.Fatal("non-global index was write locked")
			}
			if bytes.Equal(nvGlobalNamed(t, tr, ownerIdx).Name.Buffer, ownerName) ||
				bytes.Equal(nvGlobalNamed(t, tr, platformIdx).Name.Buffer, platformName) {
				t.Fatal("global lock did not change a locked index Name")
			}
			if got := nvGlobalRead(t, tr, ownerIdx, tpm2.TPMRHOwner, 8); !bytes.Equal(got, []byte("owner002")) {
				t.Fatalf("locked owner read = %q", got)
			}
			if got := nvGlobalRead(t, tr, platformIdx, tpm2.TPMRHPlatform, 8); !bytes.Equal(got, []byte("plat0001")) {
				t.Fatalf("locked platform read = %q", got)
			}
			if err := nvGlobalWrite(t, tr, ownerIdx, tpm2.TPMRHOwner, []byte("blocked!"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Fatalf("locked owner write: %v, want TPM_RC_NV_LOCKED", err)
			}
			if err := nvGlobalWrite(t, tr, platformIdx, tpm2.TPMRHPlatform, []byte("blocked!"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Fatalf("locked platform write: %v, want TPM_RC_NV_LOCKED", err)
			}
			if got := nvGlobalRead(t, tr, ownerIdx, tpm2.TPMRHOwner, 8); !bytes.Equal(got, []byte("owner002")) {
				t.Fatalf("locked owner data changed: %q", got)
			}
			if got := nvGlobalRead(t, tr, platformIdx, tpm2.TPMRHPlatform, 8); !bytes.Equal(got, []byte("plat0001")) {
				t.Fatalf("locked platform data changed: %q", got)
			}
			if err := nvGlobalWrite(t, tr, plainIdx, tpm2.TPMRHOwner, []byte("plainok!"), 0); err != nil {
				t.Fatalf("non-global write: %v", err)
			}
			if got := nvGlobalRead(t, tr, plainIdx, tpm2.TPMRHOwner, 8); !bytes.Equal(got, []byte("plainok!")) {
				t.Fatalf("non-global read = %q", got)
			}

			// A later definition is unaffected until another global lock.
			nvGlobalDefine(t, tr, tpm2.TPMRHOwner, laterIdx, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, GlobalLock: true, NoDA: true,
			}, 8)
			if nvGlobalPublic(t, tr, laterIdx).Attributes.WriteLocked {
				t.Fatal("later definition inherited a previous global lock")
			}
			if err := nvGlobalWrite(t, tr, laterIdx, tpm2.TPMRHOwner, []byte("laterok!"), 0); err != nil {
				t.Fatalf("later definition write: %v", err)
			}
			if got := nvGlobalRead(t, tr, laterIdx, tpm2.TPMRHOwner, 8); !bytes.Equal(got, []byte("laterok!")) {
				t.Fatalf("later definition read = %q", got)
			}
			if rc := nvGlobalCall(t, tr, tpm2.TPMRHPlatform, nil); rc != 0 {
				t.Fatalf("platform-authorized NV_GlobalWriteLock: %v", rc)
			}
			if !nvGlobalPublic(t, tr, laterIdx).Attributes.WriteLocked {
				t.Fatal("later GLOBALLOCK index was not locked")
			}
			if bytes.Equal(nvGlobalNamed(t, tr, ownerIdx).Name.Buffer, ownerName) {
				t.Fatal("repeated global lock changed the already locked Name")
			}
			if err := nvGlobalWrite(t, tr, laterIdx, tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Fatalf("later locked write: %v, want TPM_RC_NV_LOCKED", err)
			}
		})
	}
}

func nvGlobalLifecycleSetup(t *testing.T, tr transport.TPM) {
	t.Helper()
	const (
		tempIdx         = tpm2.TPMHandle(0x01500611)
		defUnwrittenIdx = tpm2.TPMHandle(0x01500612)
		defWrittenIdx   = tpm2.TPMHandle(0x01500613)
		indUnwrittenIdx = tpm2.TPMHandle(0x01500614)
		indWrittenIdx   = tpm2.TPMHandle(0x01500615)
		platformIdx     = tpm2.TPMHandle(0x01500616)
		plainIdx        = tpm2.TPMHandle(0x01500617)
	)
	nvGlobalDefine(t, tr, tpm2.TPMRHOwner, tempIdx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, GlobalLock: true, NoDA: true,
	}, 8)
	nvGlobalDefine(t, tr, tpm2.TPMRHOwner, defUnwrittenIdx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, GlobalLock: true, WriteDefine: true, NoDA: true,
	}, 8)
	nvGlobalDefine(t, tr, tpm2.TPMRHOwner, defWrittenIdx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, GlobalLock: true, WriteDefine: true, NoDA: true,
	}, 8)
	nvGlobalDefine(t, tr, tpm2.TPMRHOwner, indUnwrittenIdx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, WriteDefine: true, NoDA: true,
	}, 8)
	nvGlobalDefine(t, tr, tpm2.TPMRHOwner, indWrittenIdx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, WriteDefine: true, NoDA: true,
	}, 8)
	nvGlobalDefine(t, tr, tpm2.TPMRHPlatform, platformIdx, tpm2.TPMANV{
		PlatformCreate: true, PPRead: true, PPWrite: true, GlobalLock: true, NoDA: true,
	}, 8)
	nvGlobalDefine(t, tr, tpm2.TPMRHOwner, plainIdx, tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true, NoDA: true,
	}, 8)
	for _, w := range []struct {
		idx  tpm2.TPMHandle
		auth tpm2.TPMHandle
		data string
	}{
		{tempIdx, tpm2.TPMRHOwner, "tempold!"},
		{defWrittenIdx, tpm2.TPMRHOwner, "defold!!"},
		{indWrittenIdx, tpm2.TPMRHOwner, "indold!!"},
		{platformIdx, tpm2.TPMRHPlatform, "platold!"},
	} {
		if err := nvGlobalWrite(t, tr, w.idx, w.auth, []byte(w.data), 0); err != nil {
			t.Fatalf("setup write 0x%x: %v", uint32(w.idx), err)
		}
	}
	for _, idx := range []tpm2.TPMHandle{indUnwrittenIdx, indWrittenIdx} {
		if _, err := (tpm2.NVWriteLock{
			AuthHandle: tpm2.TPMRHOwner,
			NVIndex:    nvGlobalNamed(t, tr, idx),
		}).Execute(tr); err != nil {
			t.Fatalf("setup NV_WriteLock(0x%x): %v", uint32(idx), err)
		}
	}
	if rc := nvGlobalCall(t, tr, tpm2.TPMRHPlatform, nil); rc != 0 {
		t.Fatalf("setup NV_GlobalWriteLock: %v", rc)
	}
	for _, idx := range []tpm2.TPMHandle{
		tempIdx, defUnwrittenIdx, defWrittenIdx, indUnwrittenIdx, indWrittenIdx, platformIdx,
	} {
		if !nvGlobalPublic(t, tr, idx).Attributes.WriteLocked {
			t.Fatalf("setup index 0x%x is not write locked", uint32(idx))
		}
	}
	if nvGlobalPublic(t, tr, plainIdx).Attributes.WriteLocked {
		t.Fatal("setup locked a non-global index")
	}
}

func nvGlobalLifecycleCheck(t *testing.T, tr transport.TPM) {
	t.Helper()
	const (
		tempIdx         = tpm2.TPMHandle(0x01500611)
		defUnwrittenIdx = tpm2.TPMHandle(0x01500612)
		defWrittenIdx   = tpm2.TPMHandle(0x01500613)
		indUnwrittenIdx = tpm2.TPMHandle(0x01500614)
		indWrittenIdx   = tpm2.TPMHandle(0x01500615)
		platformIdx     = tpm2.TPMHandle(0x01500616)
		plainIdx        = tpm2.TPMHandle(0x01500617)
	)
	for _, tc := range []struct {
		idx    tpm2.TPMHandle
		locked bool
	}{
		{tempIdx, false},
		{defUnwrittenIdx, false},
		{defWrittenIdx, true},
		{indUnwrittenIdx, false},
		{indWrittenIdx, true},
		{platformIdx, false},
		{plainIdx, false},
	} {
		if got := nvGlobalPublic(t, tr, tc.idx).Attributes.WriteLocked; got != tc.locked {
			t.Errorf("index 0x%x WriteLocked=%v, want %v", uint32(tc.idx), got, tc.locked)
		}
	}
	for _, w := range []struct {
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
		if err := nvGlobalWrite(t, tr, w.idx, w.auth, []byte(w.data), 0); err != nil {
			t.Errorf("write 0x%x after startup: %v", uint32(w.idx), err)
			continue
		}
		if got := nvGlobalRead(t, tr, w.idx, w.auth, 8); !bytes.Equal(got, []byte(w.data)) {
			t.Errorf("read 0x%x after startup = %q, want %q", uint32(w.idx), got, w.data)
		}
	}
	for _, locked := range []struct {
		idx  tpm2.TPMHandle
		data string
	}{
		{defWrittenIdx, "defold!!"},
		{indWrittenIdx, "indold!!"},
	} {
		if err := nvGlobalWrite(t, tr, locked.idx, tpm2.TPMRHOwner, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
			t.Errorf("write 0x%x after startup: %v, want TPM_RC_NV_LOCKED", uint32(locked.idx), err)
		}
		if got := nvGlobalRead(t, tr, locked.idx, tpm2.TPMRHOwner, 8); !bytes.Equal(got, []byte(locked.data)) {
			t.Errorf("read 0x%x after startup = %q, want %q", uint32(locked.idx), got, locked.data)
		}
	}
}

func TestNVGlobalWriteLockLifecycle(t *testing.T) {
	transitions := []struct {
		name              string
		shutdown, startup tpm2.TPMSU
	}{
		{"reset", tpm2.TPMSUClear, tpm2.TPMSUClear},
		{"restart", tpm2.TPMSUState, tpm2.TPMSUClear},
	}
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			switch engine {
			case "platform":
				for _, tc := range transitions {
					t.Run(tc.name, func(t *testing.T) {
						tr := stateEngine(t, engine)
						nvGlobalLifecycleSetup(t, tr)
						if _, err := (tpm2.Shutdown{ShutdownType: tc.shutdown}).Execute(tr); err != nil {
							t.Fatalf("Shutdown: %v", err)
						}
						if _, err := (tpm2.Startup{StartupType: tc.startup}).Execute(tr); err != nil {
							t.Fatalf("Startup: %v", err)
						}
						nvGlobalLifecycleCheck(t, tr)
					})
				}
			case "Microsoft":
				t.Run("reset", func(t *testing.T) {
					s, err := simulator.GetWithFixedSeedInsecure(8)
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = s.Close() })
					tr := transport.FromReadWriteCloser(s)
					nvGlobalLifecycleSetup(t, tr)
					if err := s.Reset(); err != nil {
						t.Fatalf("Reset: %v", err)
					}
					nvGlobalLifecycleCheck(t, tr)
				})
			case "swtpm":
				for _, tc := range transitions {
					t.Run(tc.name, func(t *testing.T) {
						dir := t.TempDir()
						if !t.Run("shutdown", func(t *testing.T) {
							tr := bootSWTPM(t, dir, tpm2.TPMSUClear)
							nvGlobalLifecycleSetup(t, tr)
							if _, err := (tpm2.Shutdown{ShutdownType: tc.shutdown}).Execute(tr); err != nil {
								t.Fatalf("Shutdown: %v", err)
							}
						}) {
							return
						}
						nvGlobalLifecycleCheck(t, bootSWTPM(t, dir, tc.startup))
					})
				}
			}
		})
	}
}
