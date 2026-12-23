package refsim

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// TestNVStateTrajectory follows an ordinary owner-managed NV index through
// definition, first write, partial reads, refused overruns, write locking,
// and deletion. Every state observation is checked against the TPM values,
// not merely compared between implementations.
func TestNVStateTrajectory(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)

			const idx = tpm2.TPMHandle(0x01500020)
			payload := []byte("0123456789abcdef")
			attrs := tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true,
				AuthRead: true, AuthWrite: true,
				WriteDefine: true, NoDA: true,
			}
			pub := tpm2.TPMSNVPublic{
				NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
				Attributes: attrs, DataSize: uint16(len(payload)),
			}
			if _, err := (tpm2.NVDefineSpace{
				AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub),
			}).Execute(tr); err != nil {
				t.Fatalf("NV_DefineSpace: %v", err)
			}

			initialName := requireNVPublic(t, tr, idx, attrs, uint16(len(payload)))
			named := tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: initialName}}

			// An unwritten ordinary index may not be read, even by the owner.
			_, err := (tpm2.NVRead{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: uint16(len(payload)),
			}).Execute(tr)
			if !errors.Is(err, tpm2.TPMRCNVUninitialized) {
				t.Fatalf("NV_Read before write: %v, want TPM_RC_NV_UNINITIALIZED", err)
			}

			if _, err := (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
				Data: tpm2.TPM2BMaxNVBuffer{Buffer: payload},
			}).Execute(tr); err != nil {
				t.Fatalf("NV_Write: %v", err)
			}
			written := attrs
			written.Written = true
			writtenName := requireNVPublic(t, tr, idx, written, uint16(len(payload)))
			named.Name = tpm2.TPM2BName{Buffer: writtenName}
			if bytes.Equal(writtenName, initialName) {
				t.Error("writing did not change the NV index Name")
			}

			read := func(size, offset uint16) []byte {
				t.Helper()
				rsp, err := (tpm2.NVRead{
					AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: size, Offset: offset,
				}).Execute(tr)
				if err != nil {
					t.Fatalf("NV_Read(%d at %d): %v", size, offset, err)
				}
				return rsp.Data.Buffer
			}
			if got := read(uint16(len(payload)), 0); !bytes.Equal(got, payload) {
				t.Errorf("full NV_Read = %q, want %q", got, payload)
			}
			if got, want := read(6, 4), payload[4:10]; !bytes.Equal(got, want) {
				t.Errorf("partial NV_Read = %q, want %q", got, want)
			}

			// A partial overwrite changes the bytes, but no public attribute.
			patch := []byte("ABC")
			if _, err := (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Offset: 5,
				Data: tpm2.TPM2BMaxNVBuffer{Buffer: patch},
			}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			copy(payload[5:], patch)
			if got := read(uint16(len(payload)), 0); !bytes.Equal(got, payload) {
				t.Fatalf("after partial write: %q, want %q", got, payload)
			}
			if name := requireNVPublic(t, tr, idx, written, uint16(len(payload))); !bytes.Equal(name, writtenName) {
				t.Error("overwrite changed the Name")
			}

			// A read crossing the end of the index is refused without changing it.
			if _, err := (tpm2.NVRead{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 4, Offset: 14,
			}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVRange) {
				t.Errorf("overrunning NV_Read: %v, want TPM_RC_NV_RANGE", err)
			}
			// A write crossing the end is likewise refused before any byte changes.
			if _, err := (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
				Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("wxyz")}, Offset: 14,
			}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVRange) {
				t.Errorf("overrunning NV_Write: %v, want TPM_RC_NV_RANGE", err)
			}
			// An offset beyond the index reports TPM_RC_VALUE on parameter 2.
			_, err = (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
				Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("!")}, Offset: 17,
			}).Execute(tr)
			wantValueAtParameter(t, err, 2)
			if got := read(uint16(len(payload)), 0); !bytes.Equal(got, payload) {
				t.Errorf("NV data changed after refused writes: %q, want %q", got, payload)
			}

			if _, err := (tpm2.NVWriteLock{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			}).Execute(tr); err != nil {
				t.Fatalf("NV_WriteLock: %v", err)
			}
			locked := written
			locked.WriteLocked = true
			lockedName := requireNVPublic(t, tr, idx, locked, uint16(len(payload)))
			named.Name = tpm2.TPM2BName{Buffer: lockedName}
			if bytes.Equal(lockedName, writtenName) {
				t.Error("write locking did not change the NV index Name")
			}

			if _, err := (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
				Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("tampered")},
			}).Execute(tr); !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Errorf("NV_Write after lock: %v, want TPM_RC_NV_LOCKED", err)
			}
			if got := read(uint16(len(payload)), 0); !bytes.Equal(got, payload) {
				t.Errorf("NV data changed after locked write: %q, want %q", got, payload)
			}
			if name := requireNVPublic(t, tr, idx, locked, uint16(len(payload))); !bytes.Equal(name, lockedName) {
				t.Error("refused write changed the NV public area or Name")
			}

			if _, err := (tpm2.NVUndefineSpace{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			}).Execute(tr); err != nil {
				t.Fatalf("NV_UndefineSpace: %v", err)
			}
			_, err = (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
			wantHandleErrorAt(t, err, 1)
			_, err = (tpm2.NVRead{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 1,
			}).Execute(tr)
			wantHandleErrorAt(t, err, 2)
		})
	}
}

// TestNVCounterStateTrajectory checks that a typed counter starts unwritten,
// takes the first increment value and changes its Name only when WRITTEN is set.
func TestNVCounterStateTrajectory(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)

			const idx = tpm2.TPMHandle(0x01500021)
			attrs := tpm2.TPMANV{
				NT:        tpm2.TPMNTCounter,
				OwnerRead: true, OwnerWrite: true,
				AuthRead: true, AuthWrite: true,
				NoDA: true,
			}
			pub := tpm2.TPMSNVPublic{
				NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
				Attributes: attrs, DataSize: 8,
			}
			if _, err := (tpm2.NVDefineSpace{
				AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub),
			}).Execute(tr); err != nil {
				t.Fatalf("NV_DefineSpace counter: %v", err)
			}

			unwrittenName := requireNVPublic(t, tr, idx, attrs, 8)
			named := tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: unwrittenName}}
			if _, err := (tpm2.NVIncrement{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			}).Execute(tr); err != nil {
				t.Fatalf("NV_Increment: %v", err)
			}
			written := attrs
			written.Written = true
			writtenName := requireNVPublic(t, tr, idx, written, 8)
			named.Name = tpm2.TPM2BName{Buffer: writtenName}
			if bytes.Equal(writtenName, unwrittenName) {
				t.Error("incrementing an unwritten counter did not change its Name")
			}

			read := func() []byte {
				t.Helper()
				rsp, err := (tpm2.NVRead{
					AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: 8,
				}).Execute(tr)
				if err != nil {
					t.Fatalf("NV_Read counter: %v", err)
				}
				return rsp.Data.Buffer
			}
			if got, want := read(), []byte{0, 0, 0, 0, 0, 0, 0, 1}; !bytes.Equal(got, want) {
				t.Errorf("counter after first increment = %x, want %x", got, want)
			}
			if _, err := (tpm2.NVIncrement{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			}).Execute(tr); err != nil {
				t.Fatalf("second NV_Increment: %v", err)
			}
			if name := requireNVPublic(t, tr, idx, written, 8); !bytes.Equal(name, writtenName) {
				t.Error("incrementing a written counter changed its Name")
			}
			if got, want := read(), []byte{0, 0, 0, 0, 0, 0, 0, 2}; !bytes.Equal(got, want) {
				t.Errorf("counter after second increment = %x, want %x", got, want)
			}
		})
	}
}

// requireNVPublic checks every public field and the derived Name of an NV
// index, returning the Name for use in subsequent named handles.
func requireNVPublic(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, attrs tpm2.TPMANV, dataSize uint16) []byte {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	got, err := rsp.NVPublic.Contents()
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x) public area: %v", uint32(idx), err)
	}
	want := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: attrs, DataSize: dataSize,
	}
	if got.NVIndex != want.NVIndex || got.NameAlg != want.NameAlg ||
		got.Attributes != want.Attributes || got.DataSize != want.DataSize ||
		!bytes.Equal(got.AuthPolicy.Buffer, want.AuthPolicy.Buffer) {
		t.Errorf("NV_ReadPublic(0x%x) public = %+v, want %+v", uint32(idx), *got, want)
	}
	digest := sha256.Sum256(tpm2.Marshal(want))
	wantName := []byte{byte(tpm2.TPMAlgSHA256 >> 8), byte(tpm2.TPMAlgSHA256)}
	wantName = append(wantName, digest[:]...)
	if !bytes.Equal(rsp.NVName.Buffer, wantName) {
		t.Errorf("NV_ReadPublic(0x%x) Name = %x, want %x", uint32(idx), rsp.NVName.Buffer, wantName)
	}
	return rsp.NVName.Buffer
}

// wantHandleErrorAt requires a format-one TPM_RC_HANDLE naming the 1-based
// handle position in the command's handle area.
func wantHandleErrorAt(t *testing.T, err error, want int) {
	t.Helper()
	var detail tpm2.TPMFmt1Error
	if !errors.Is(err, tpm2.TPMRCHandle) || !errors.As(err, &detail) {
		t.Errorf("expected TPM_RC_HANDLE on handle %d, got %v", want, err)
		return
	}
	if ok, got := detail.Handle(); !ok || got != want {
		t.Errorf("expected TPM_RC_HANDLE on handle %d, got %v", want, err)
	}
}

// A complete TPM2B_MAX_NV_BUFFER of 1025 bytes exceeds the wire limit
// even when the ordinary index has room. A refused write preserves its Name.
func TestNVWriteBoundary(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const index = tpm2.TPMHandle(0x0150015a)
			attrs := tpm2.TPMANV{OwnerRead: true, OwnerWrite: true}
			pub := tpm2.TPMSNVPublic{NVIndex: index, NameAlg: tpm2.TPMAlgSHA256, Attributes: attrs, DataSize: 2048}
			if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			name := requireNVPublic(t, tr, index, attrs, 2048)
			n := tpm2.NamedHandle{Handle: index, Name: tpm2.TPM2BName{Buffer: name}}
			write := tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: n, Data: tpm2.TPM2BMaxNVBuffer{Buffer: bytes.Repeat([]byte{7}, 1025)}}
			if _, err := write.Execute(tr); protectedPolicyLockoutRC(err) != 0x1d5 {
				t.Errorf("1025-byte NV_Write: %v, want SIZE at parameter 1", err)
			}
			if !bytes.Equal(name, requireNVPublic(t, tr, index, attrs, 2048)) {
				t.Fatal("Name changed after refusal")
			}
			write.Data.Buffer = write.Data.Buffer[:1024]
			if _, err := write.Execute(tr); err != nil {
				t.Fatal(err)
			}
			attrs.Written = true
			n.Name.Buffer = requireNVPublic(t, tr, index, attrs, 2048)
			r, err := (tpm2.NVRead{AuthHandle: tpm2.TPMRHOwner, NVIndex: n, Size: 1024}).Execute(tr)
			if err != nil || !bytes.Equal(r.Data.Buffer, write.Data.Buffer) {
				t.Fatalf("1024-byte readback: %v", err)
			}
		})
	}
}
