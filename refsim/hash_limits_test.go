package refsim

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func TestHashInputLimits(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			checkHashInput(t, stateEngine(t, engine))
		})
	}
}

func TestSignTicketHierarchy(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			checkTicketHierarchy(t, stateEngine(t, engine), engine == "platform")
		})
	}
}

func TestFirstPartialNVWrite(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			fill := byte(0xff)
			if engine == "platform" {
				fill = 0
			}
			checkFirstPartialWrite(t, stateEngine(t, engine), fill)
		})
	}
}

func TestFWTPMBoundaries(t *testing.T) {
	bin := os.Getenv("TPMSIM_FWTPM")
	if bin == "" {
		t.Skip("set TPMSIM_FWTPM to the pinned fwTPM server")
	}
	tr := startFWTPM(t, bin)
	checkHashInput(t, tr)
	checkTicketHierarchy(t, tr, false)
	checkFirstPartialWrite(t, tr, 0xff)
	checkSigningBounds(t, tr, 0x095)
}

func checkHashInput(t *testing.T, tr transport.TPM) {
	t.Helper()
	n := variableNVInventoryProperty(t, tr, tpm2.TPMPTInputBuffer)
	if n == 0 || n >= 65535 {
		t.Fatalf("invalid input limit %d", n)
	}
	t.Logf("TPM_PT_INPUT_BUFFER = %d", n)
	_, err := (tpm2.Hash{HashAlg: tpm2.TPMAlgNull, Hierarchy: tpm2.TPMRHLockout}).Execute(tr)
	if rc := peerRC(t, err); rc != 0x2c3 {
		t.Errorf("hash before hierarchy: got %#x want 0x2c3", rc)
	}
	input := bytes.Repeat([]byte{0x51}, int(n)+1)
	for _, tc := range []struct {
		name string
		data []byte
		hier tpm2.TPMHandle
		rc   uint32
	}{
		{"limit", input[:n], tpm2.TPMRHOwner, 0},
		{"over", input, tpm2.TPMRHOwner, 0x1d5},
		{"invalid hierarchy", input[:32], tpm2.TPMRHLockout, 0x3c4},
		{"size before hierarchy", input, tpm2.TPMRHLockout, 0x1d5},
		{"NULL", input[:32], tpm2.TPMRHNull, 0},
		{"retry", input[:32], tpm2.TPMRHOwner, 0},
	} {
		h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: tc.data}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tc.hier}).Execute(tr)
		if rc := peerRC(t, err); rc != tc.rc {
			t.Errorf("%s: got %#x want %#x", tc.name, rc, tc.rc)
		}
		if err != nil {
			continue
		}
		sum := sha256.Sum256(tc.data)
		if !bytes.Equal(h.OutHash.Buffer, sum[:]) || h.Validation.Tag != tpm2.TPMSTHashCheck || h.Validation.Hierarchy != tc.hier || (len(h.Validation.Digest.Buffer) == 0) != (tc.hier == tpm2.TPMRHNull) {
			t.Errorf("%s: wrong digest or ticket", tc.name)
		}
	}
}

// Part 1 §11.5 concerns the ticket issuer. The signing key remains
// available in the endorsement hierarchy throughout the test.
func checkTicketHierarchy(t *testing.T, tr transport.TPM, local bool) {
	t.Helper()
	ak := signedEvidenceAK(t, tr, tpm2.TPMAlgECC)
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	hash := tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("data")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}
	h, err := hash.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	sign := tpm2.Sign{KeyHandle: key, Digest: h.OutHash, InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, Validation: h.Validation}
	if _, err := sign.Execute(tr); err != nil {
		t.Fatal(err)
	}
	control := func(enabled byte) {
		hierarchyRaw(t, tr, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, append(binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner)), enabled))
	}
	control(0)
	h, err = hash.Execute(tr)
	if err != nil || len(h.Validation.Digest.Buffer) == 0 {
		t.Fatal("Hash during disable", err)
	}
	want := uint32(0)
	if local {
		want = 0x3e0
	}
	_, err = sign.Execute(tr)
	if rc := peerRC(t, err); rc != want {
		t.Errorf("disabled issuer: got %#x want %#x", rc, want)
	}
	control(1)
	if _, err := sign.Execute(tr); err != nil {
		t.Fatal("reuse after re-enable", err)
	}
}

// Part 1 §34.2.6.2 permits either initial fill for these unwritten bytes.
func checkFirstPartialWrite(t *testing.T, tr transport.TPM, fill byte) {
	t.Helper()
	const idx = tpm2.TPMHandle(0x01500058)
	named := nvOpsDefine(t, tr, idx, tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, NoDA: true}, 2)
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte{0x55}}}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	if got := nvOpsRead(t, tr, variableNVInventoryNamed(t, tr, idx), 2); !bytes.Equal(got, []byte{0x55, fill}) {
		t.Errorf("first partial write %x, expected 55 %02x", got, fill)
	}
}
