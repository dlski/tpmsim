package conformance_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func statePathDefineNV(t *testing.T, s *tpmsim.TPM, idx tpm2.TPMHandle, data []byte) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			OwnerRead: true, OwnerWrite: true,
			AuthRead: true, AuthWrite: true, NoDA: true,
		},
		DataSize: uint16(len(data)),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner,
		PublicInfo: tpm2.New2B(pub),
	}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	nrp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: nrp.NVName}
	statePathWriteNV(t, s, named, data)
	return named
}

func statePathWriteNV(t *testing.T, s *tpmsim.TPM, named tpm2.NamedHandle, data []byte) {
	t.Helper()
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
		Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data},
	}).Execute(s.Transport()); err != nil {
		t.Fatalf("NV_Write(0x%x): %v", uint32(named.Handle), err)
	}
}

func statePathReadNV(t *testing.T, s *tpmsim.TPM, named tpm2.NamedHandle, size int) []byte {
	t.Helper()
	r, err := (tpm2.NVRead{
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    named,
		Size:       uint16(size),
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_Read(0x%x): %v", uint32(named.Handle), err)
	}
	return append([]byte(nil), r.Data.Buffer...)
}

func statePathStartPolicySession(t *testing.T, s *tpmsim.TPM) tpm2.TPMHandle {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey: tpm2.TPMRHNull, Bind: tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: make([]byte, 32)},
		SessionType: tpm2.TPMSEPolicy,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("StartAuthSession: %v", err)
	}
	return r.SessionHandle
}

func TestStatePathCheckpointVisibility(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tpm.state")
	idx := tpm2.TPMHandle(0x01500120)
	first := []byte("checkpoint-before-crash")
	second := []byte("checkpoint-after-close!")

	writer := openBasicPlatform(t, tpmsim.WithSeed([]byte("state-path-crash")), tpmsim.WithStatePath(path))
	named := statePathDefineNV(t, writer, idx, first)
	oldObj := createPrimary(t, writer.Transport(), tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	oldSess := statePathStartPolicySession(t, writer)
	if err := writer.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	checkpoint, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading first checkpoint: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading state directory: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("state directory has %d entries after Close, want only %s", len(entries), filepath.Base(path))
	}

	// Reopen from the published checkpoint: NV survives, transient handles do not.
	reopened := openBasicPlatform(t, tpmsim.WithStatePath(path))
	if got := statePathReadNV(t, reopened, named, len(first)); !bytes.Equal(got, first) {
		t.Fatalf("NV after first reopen = %q, want %q", got, first)
	}
	tr := reopened.Transport()
	if _, err := (tpm2.ReadPublic{ObjectHandle: oldObj.ObjectHandle}).Execute(tr); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("old transient object after reopen: %v, want TPM_RC_REFERENCE_H0", err)
	}
	if _, err := (tpm2.PolicyGetDigest{PolicySession: oldSess}).Execute(tr); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("old policy session after reopen: %v, want TPM_RC_REFERENCE_H0", err)
	}

	// Change the NV slot and load fresh transient state, but do not Close yet.
	statePathWriteNV(t, reopened, named, second)
	liveObj := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	liveSess := statePathStartPolicySession(t, reopened)
	if got := statePathReadNV(t, reopened, named, len(second)); !bytes.Equal(got, second) {
		t.Fatalf("NV in live TPM = %q, want %q", got, second)
	}

	// An independent reader before the second Close still sees the prior
	// checkpoint, not the live changes. Open from the bytes so it cannot publish.
	pending, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading state path before second Close: %v", err)
	}
	if !bytes.Equal(pending, checkpoint) {
		t.Fatal("state path changed before the second Close")
	}
	reader := openBasicPlatform(t, tpmsim.WithState(pending))
	if got := statePathReadNV(t, reader, named, len(first)); !bytes.Equal(got, first) {
		t.Fatalf("independent reader NV = %q, want prior %q", got, first)
	}
	if _, err := (tpm2.ReadPublic{ObjectHandle: liveObj.ObjectHandle}).Execute(reader.Transport()); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("live transient object leaked into independent reader: %v, want TPM_RC_REFERENCE_H0", err)
	}
	if _, err := (tpm2.PolicyGetDigest{PolicySession: liveSess}).Execute(reader.Transport()); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("live policy session leaked into independent reader: %v, want TPM_RC_REFERENCE_H0", err)
	}
	if err := reader.Close(); err != nil {
		t.Fatalf("closing independent reader: %v", err)
	}
	if still, err := os.ReadFile(path); err != nil || !bytes.Equal(still, checkpoint) {
		t.Fatalf("independent reader changed the published state file: %v", err)
	}

	if err := reopened.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	closedBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading newly closed checkpoint: %v", err)
	}
	if bytes.Equal(closedBytes, checkpoint) {
		t.Fatal("second Close published the same bytes as the prior checkpoint")
	}
	frozen, err := reopened.State()
	if err != nil {
		t.Fatalf("State after second Close: %v", err)
	}
	if !bytes.Equal(frozen, closedBytes) {
		t.Fatal("closed State differs from the bytes published at Close")
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading state directory after second Close: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("state directory has %d entries after second Close, want only %s", len(entries), filepath.Base(path))
	}

	final := openBasicPlatform(t, tpmsim.WithStatePath(path))
	if got := statePathReadNV(t, final, named, len(second)); !bytes.Equal(got, second) {
		t.Fatalf("NV after second reopen = %q, want %q", got, second)
	}
	if _, err := (tpm2.ReadPublic{ObjectHandle: liveObj.ObjectHandle}).Execute(final.Transport()); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("transient object after second reopen: %v, want TPM_RC_REFERENCE_H0", err)
	}
	if _, err := (tpm2.PolicyGetDigest{PolicySession: liveSess}).Execute(final.Transport()); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("policy session after second reopen: %v, want TPM_RC_REFERENCE_H0", err)
	}
	if err := final.Close(); err != nil {
		t.Fatalf("final Close: %v", err)
	}
}

func TestStatePathFailedPublishReportsCloseError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tpm.state")
	idx := tpm2.TPMHandle(0x01500130)
	first := []byte("prior-checkpoint")
	second := []byte("unpublished-data")

	initial := openBasicPlatform(t, tpmsim.WithSeed([]byte("state-path-publish")), tpmsim.WithStatePath(path))
	named := statePathDefineNV(t, initial, idx, first)
	if err := initial.Close(); err != nil {
		t.Fatalf("initial Close: %v", err)
	}
	prior, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading prior checkpoint: %v", err)
	}

	writer := openBasicPlatform(t, tpmsim.WithStatePath(path))
	if got := statePathReadNV(t, writer, named, len(first)); !bytes.Equal(got, first) {
		t.Fatalf("NV before change = %q, want %q", got, first)
	}
	statePathWriteNV(t, writer, named, second)

	// Block publication by moving the prior file aside and putting a directory
	// at the target, so the final rename fails after the temporary write.
	priorPath := filepath.Join(dir, "prior.state")
	if err := os.Rename(path, priorPath); err != nil {
		t.Fatalf("moving prior checkpoint: %v", err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("creating directory at state path: %v", err)
	}
	if err := writer.Close(); err == nil {
		t.Fatal("Close reported success despite a failed publish")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading directory after failed publish: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tpmsim-") {
			t.Fatalf("failed publish left temporary file %q", entry.Name())
		}
	}
	kept, err := os.ReadFile(priorPath)
	if err != nil {
		t.Fatalf("reading prior checkpoint after failure: %v", err)
	}
	if !bytes.Equal(kept, prior) {
		t.Fatal("failed publish altered the prior checkpoint")
	}
	// A failed Close leaves the TPM usable with its unpublished change.
	if got := statePathReadNV(t, writer, named, len(second)); !bytes.Equal(got, second) {
		t.Fatalf("NV after failed Close = %q, want %q", got, second)
	}

	if err := os.Remove(path); err != nil {
		t.Fatalf("removing blocking directory: %v", err)
	}
	if err := os.Rename(priorPath, path); err != nil {
		t.Fatalf("restoring prior checkpoint: %v", err)
	}
	beforeRetry, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(beforeRetry, prior) {
		t.Fatalf("prior checkpoint changed during repair: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("Close after repairing path: %v", err)
	}
	published, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading published checkpoint: %v", err)
	}
	if bytes.Equal(published, prior) {
		t.Fatal("retried Close did not publish the new bytes")
	}
	frozen, err := writer.State()
	if err != nil {
		t.Fatalf("State after retried Close: %v", err)
	}
	if !bytes.Equal(frozen, published) {
		t.Fatal("closed State differs from the retried published bytes")
	}
	entries, err = os.ReadDir(dir)
	if err != nil {
		t.Fatalf("reading directory after retry: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("directory after retry has %d entries, want only %s", len(entries), filepath.Base(path))
	}

	reopened := openBasicPlatform(t, tpmsim.WithStatePath(path))
	if got := statePathReadNV(t, reopened, named, len(second)); !bytes.Equal(got, second) {
		t.Fatalf("NV after reopened retry = %q, want %q", got, second)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("reopened Close: %v", err)
	}
}

func TestStatePathCorruptCheckpointFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tpm.state")
	idx := tpm2.TPMHandle(0x01500140)
	value := []byte("durable-value")

	initial := openBasicPlatform(t, tpmsim.WithSeed([]byte("state-path-corrupt")), tpmsim.WithStatePath(path))
	named := statePathDefineNV(t, initial, idx, value)
	if err := initial.Close(); err != nil {
		t.Fatalf("initial Close: %v", err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("reading good checkpoint: %v", err)
	}
	corrupt := append([]byte(nil), good...)
	corrupt[len(corrupt)-1] ^= 0xff
	badPath := filepath.Join(dir, "corrupt.state")
	if err := os.WriteFile(badPath, corrupt, 0o600); err != nil {
		t.Fatalf("writing corrupt checkpoint: %v", err)
	}

	// Neither a fallback image nor a seed may make a corrupt existing path open.
	failed, err := tpmsim.NewBuilder().
		Profile(tpmsim.DefaultProfile().WithPlatformCommands()).
		With(
			tpmsim.WithStatePath(badPath),
			tpmsim.WithState(good),
			tpmsim.WithSeed([]byte("would-manufacture")),
		).
		Open()
	if failed != nil {
		_ = failed.Close()
		t.Fatal("corrupt state path returned a TPM")
	}
	if !errors.Is(err, tpmsim.ErrState) {
		t.Fatalf("corrupt checkpoint: %v, want ErrState", err)
	}
	after, err := os.ReadFile(badPath)
	if err != nil {
		t.Fatalf("reading corrupt checkpoint after refusal: %v", err)
	}
	if !bytes.Equal(after, corrupt) {
		t.Fatal("a refused open modified the corrupt state file")
	}

	// The uncorrupted checkpoint still opens and retains its NV data.
	reopened := openBasicPlatform(t, tpmsim.WithStatePath(path))
	if got := statePathReadNV(t, reopened, named, len(value)); !bytes.Equal(got, value) {
		t.Fatalf("NV from good checkpoint = %q, want %q", got, value)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("good checkpoint Close: %v", err)
	}
}
