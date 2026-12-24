package refsim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// fwTPM accepts raw TPM frames on its command socket. TCP can split a
// large attestation across reads, so use the TPM response size as framing.
type fwSocket struct{ net.Conn }

func (s fwSocket) Send(cmd []byte) ([]byte, error) {
	if err := s.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := s.Write(cmd); err != nil {
		return nil, err
	}
	var header [10]byte
	if _, err := io.ReadFull(s, header[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(header[2:])
	if n < 10 || n > 65536 {
		return nil, fmt.Errorf("fwTPM response size %d", n)
	}
	body := make([]byte, n)
	copy(body, header[:])
	_, err := io.ReadFull(s, body[10:])
	return body, err
}

func startFWTPM(t *testing.T, server string) transport.TPM {
	t.Helper()
	bin, err := filepath.Abs(server)
	if err != nil {
		t.Fatal(err)
	}
	var ports [2]string
	var sockets [2]net.Listener
	for i := range ports {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		sockets[i] = l
		ports[i] = fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, bin, "--port", ports[0], "--platform-port", ports[1])
	cmd.Dir = t.TempDir()
	for _, l := range sockets {
		l.Close()
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	for {
		c, err := net.DialTimeout("tcp4", "127.0.0.1:"+ports[0], time.Second)
		if err == nil {
			t.Cleanup(func() { c.Close() })
			tr := fwSocket{c}
			if _, err := (tpm2.Startup{StartupType: tpm2.TPMSUClear}).Execute(tr); err != nil {
				t.Fatal("fwTPM startup", err)
			}
			return tr
		}
		select {
		case exit := <-done:
			t.Fatalf("fwTPM before connect: %v", exit)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

type pqcEngine struct {
	tr          transport.TPM
	wolf        bool
	ak, kem, ek tpm2.NamedHandle
	signer      mldsa65.Public
	qn          []byte
	nvMax       uint32
}

func TestFWTPM(t *testing.T) {
	bin := os.Getenv("TPMSIM_FWTPM")
	if bin == "" {
		t.Skip("set TPMSIM_FWTPM to the pinned fwTPM server")
	}
	d, err := tpmsim.NewBuilder().WithMLKEM().WithMLDSA().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	local := &pqcEngine{tr: d.Transport()}
	peer := &pqcEngine{tr: startFWTPM(t, bin), wolf: true}
	t.Run("tpmsim", local.compare)
	t.Run("wolfTPM", peer.compare)
	t.Run("tpmsim-to-wolfTPM", func(t *testing.T) { local.exchange(t, peer) })
	t.Run("wolfTPM-to-tpmsim", func(t *testing.T) { peer.exchange(t, local) })
}

func (e *pqcEngine) compare(t *testing.T) {
	e.discover(t)
	e.ak, e.qn = e.primary(t, tpm2.TPMRHOwner, mldsa65.Template().TPM2B(), []byte{0, 0xa1, 0, 2, 0})
	e.kem, _ = e.primary(t, tpm2.TPMRHEndorsement, mlkem768.Template().TPM2B(), []byte{0, 0xa0, 0, 0x10, 0, 2})
	e.ek, _ = e.primary(t, tpm2.TPMRHEndorsement, mlkem768.EKTemplate().TPM2B(), []byte{0, 0xa0, 0, 6, 1, 0, 0, 0x43, 0, 2})
	t.Run("Quote", e.quotes)
	t.Run("H27", e.credential)
	t.Run("NV", e.nv)
	if _, err := (tpm2.FlushContext{FlushHandle: e.ek.Handle}).Execute(e.tr); err != nil {
		t.Fatal(err)
	}
}

func (e *pqcEngine) discover(t *testing.T) {
	property := func(id tpm2.TPMPT) uint32 { return variableNVInventoryProperty(t, e.tr, id) }
	e.nvMax = property(tpm2.TPMPTNVBufferMax)
	rev, sets := property(tpm2.TPMPTRevision), property(0x131)
	t.Logf("revision=%d PQ sets=%#x max command=%d response=%d NV index=%d NV buffer=%d",
		rev, sets, property(tpm2.TPMPTMaxCommandSize), property(tpm2.TPMPTMaxResponseSize),
		property(tpm2.TPMPTNVIndexMax), e.nvMax)
	caps, err := (tpm2.GetCapability{Capability: tpm2.TPMCapAlgs, PropertyCount: 200}).Execute(e.tr)
	if err != nil {
		t.Fatal(err)
	}
	algs, err := caps.CapabilityData.Data.Algorithms()
	if err != nil || caps.MoreData {
		t.Fatal("incomplete algorithm listing", err)
	}
	algorithms := map[tpm2.TPMAlgID][]byte{}
	for _, a := range algs.AlgProperties {
		algorithms[a.Alg] = tpm2.Marshal(a.AlgProperties)
	}
	commands := commandAttributesReadAll(t, e.tr, 200)
	t.Logf("algorithms=%x ML-KEM flags=%x ML-DSA flags=%x", slices.Sorted(maps.Keys(algorithms)),
		algorithms[mlkem768.Algorithm], algorithms[mldsa65.Algorithm])
	t.Logf("commands (%d)=%x", len(commands), slices.Sorted(maps.Keys(commands)))
	if sets&0x12 != 0x12 || algorithms[mldsa65.Algorithm] == nil || algorithms[mlkem768.Algorithm] == nil {
		t.Fatal("missing ML-DSA-65 or ML-KEM-768")
	}
	for _, cmd := range []tpm2.TPMCC{
		tpm2.TPMCCTestParms, tpm2.TPMCCCreatePrimary, tpm2.TPMCCReadPublic, tpm2.TPMCCQuote,
		tpm2.TPMCCNVCertify, tpm2.TPMCCActivateCredential, tpm2.TPMCCLoadExternal,
		mlkem768.CCEncapsulate, mlkem768.CCDecapsulate,
	} {
		if commands[uint32(cmd)] == 0 {
			t.Fatalf("missing command %#x", cmd)
		}
	}
}

func (e *pqcEngine) primary(t *testing.T, parent tpm2.TPMHandle, pub tpm2.TPM2BPublic, params []byte) (tpm2.NamedHandle, []byte) {
	t.Helper()
	rc, _ := sendCommand(t, e.tr, tpm2.TPMCCTestParms, nil, nil, params)
	if rc != 0 {
		t.Fatalf("TestParms %x => %#x", params, rc)
	}
	k, err := (tpm2.CreatePrimary{PrimaryHandle: parent, InPublic: pub}).Execute(e.tr)
	if err != nil {
		t.Fatal("CreatePrimary", err)
	}
	p, err := (tpm2.ReadPublic{ObjectHandle: k.ObjectHandle}).Execute(e.tr)
	if err != nil {
		t.Fatal(err)
	}
	name384 := func(b []byte) []byte {
		sum := sha512.Sum384(b)
		return append([]byte{0, 12}, sum[:]...)
	}
	name := name384(k.OutPublic.Bytes())
	qn := name384(append(binary.BigEndian.AppendUint32(nil, uint32(parent)), name...))
	if !bytes.Equal(k.OutPublic.Bytes(), p.OutPublic.Bytes()) || !bytes.Equal(k.Name.Buffer, name) ||
		!bytes.Equal(p.Name.Buffer, name) || !bytes.Equal(qn, p.QualifiedName.Buffer) {
		t.Fatalf("public area, Name or Qualified Name mismatch for %x", params)
	}
	if !bytes.HasPrefix(k.OutPublic.Bytes(), pub.Bytes()[:len(pub.Bytes())-2]) {
		t.Fatalf("public parameters changed for %x", params)
	}
	if parent == tpm2.TPMRHOwner {
		e.signer, err = mldsa65.Parse(k.OutPublic)
		if err != nil {
			t.Fatal(err)
		}
	}
	return tpm2.NamedHandle{Handle: k.ObjectHandle, Name: k.Name}, qn
}

func (e *pqcEngine) verify(t *testing.T, raw, sig, challenge []byte) *tpm2.TPMSAttest {
	t.Helper()
	if err := e.signer.Verify(raw, sig); err != nil {
		t.Fatal("ML-DSA-65", err)
	}
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil || !bytes.Equal(raw, tpm2.Marshal(*a)) || !bytes.Equal(a.QualifiedSigner.Buffer, e.qn) || !bytes.Equal(a.ExtraData.Buffer, challenge) {
		t.Fatal("bad signed claims", err)
	}
	return a
}

func (e *pqcEngine) quotes(t *testing.T) {
	sel := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{128, 0, 0}}}}
	quote := func(s tpm2.Session) []byte {
		t.Helper()
		read, err := (tpm2.PCRRead{PCRSelectionIn: sel}).Execute(e.tr)
		if err != nil || len(read.PCRValues.Digests) != 1 {
			t.Fatal("PCR_Read", err)
		}
		nonce := make([]byte, 32)
		rand.Read(nonce)
		raw, sig, err := mldsa65.Quote(e.tr, e.ak, s, nonce, sel)
		if err != nil {
			t.Fatal("Quote", err)
		}
		a := e.verify(t, raw, sig, nonce)
		q, err := a.Attested.Quote()
		want := sha512.Sum384(read.PCRValues.Digests[0].Buffer)
		if err != nil || !bytes.Equal(q.PCRDigest.Buffer, want[:]) || !bytes.Equal(tpm2.Marshal(q.PCRSelect), tpm2.Marshal(sel)) {
			t.Fatal("PCR claims", err)
		}
		return q.PCRDigest.Buffer
	}
	first := quote(nil)
	extension := tpm2.TPMTHA{HashAlg: tpm2.TPMAlgSHA256, Digest: bytes.Repeat([]byte{1}, 32)}
	_, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.TPMHandle(7),
		Digests:   tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{extension}},
	}).Execute(e.tr)
	if err != nil {
		t.Fatal(err)
	}
	second := quote(nil)
	if bytes.Equal(first, second) {
		t.Fatal("PCR extension not reflected in quote")
	}
	params := append([]byte{0, 0, 0, 0x18, 0, 0xb}, tpm2.Marshal(sel)...)
	rc, _ := sendPasswordCommand(t, e.tr, tpm2.TPMCCQuote, e.ak.Handle, params)
	e.expect(t, "ECDSA Quote", rc, 0x2d2, 0x92)
	session := tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptInOut))
	if !bytes.Equal(second, quote(session)) {
		t.Fatal("PCR changed after refusal")
	}
}

func (e *pqcEngine) expect(t *testing.T, what string, got, sim, wolf uint32) {
	t.Helper()
	want := sim
	if e.wolf {
		want = wolf
	}
	if got != want {
		t.Fatalf("%s got %#x, want %#x", what, got, want)
	}
	t.Logf("%s %#x", what, got)
}

func peerRC(t *testing.T, err error) uint32 {
	t.Helper()
	if err == nil {
		return 0
	}
	var rc tpm2.TPMRC
	if !errors.As(err, &rc) {
		t.Fatal(err)
	}
	return uint32(rc)
}
