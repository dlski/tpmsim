package conformance_test

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

type nvLink struct {
	transport.TPM
	request, response int
}

func (l *nvLink) Send(cmd []byte) ([]byte, error) {
	out, err := l.TPM.Send(cmd)
	if tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:])) == tpm2.TPMCCNVCertify {
		l.request, l.response = len(cmd), len(out)
	}
	return out, err
}

type nvEvidence struct {
	device                  *tpmsim.TPM
	link                    *nvLink
	key, index              tpm2.NamedHandle
	pub                     mldsa65.Public
	signer, challenge, data []byte
}

func newNVEvidence(t testing.TB, trace bool) *nvEvidence {
	t.Helper()
	b := tpmsim.NewBuilder().WithMLDSA()
	if trace {
		b.Trace(8)
	}
	d, err := b.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	tr := d.Transport()
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := mldsa65.Parse(ak.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	read, err := (tpm2.ReadPublic{ObjectHandle: ak.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{0x1a, 0x2b, 0x3c, 0x4d}, 256)
	idx := tpm2.TPMHandle(0x01500110)
	nv := tpm2.TPMSNVPublic{NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, DataSize: uint16(len(data)),
		Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, NoDA: true}}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(nv)}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	index := func() tpm2.NamedHandle {
		p, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		return tpm2.NamedHandle{Handle: idx, Name: p.NVName}
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: index(), Data: tpm2.TPM2BMaxNVBuffer{Buffer: data}}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	return &nvEvidence{device: d, link: &nvLink{TPM: tr}, key: tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}, index: index(),
		pub: pub, signer: read.QualifiedName.Buffer, challenge: bytes.Repeat([]byte{0x5e}, 32), data: data}
}

func (e *nvEvidence) certify(protected bool, n uint16) ([]byte, []byte, error) {
	signer := tpm2.AuthHandle{Handle: e.key.Handle, Name: e.key.Name, Auth: tpm2.PasswordAuth(nil)}
	if protected {
		signer.Auth = tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptInOut))
	}
	reader := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)}
	return mldsa65.NVCertify(e.link, signer, reader, e.index, e.challenge, n, 0)
}

func (e *nvEvidence) check(t *testing.T, protected bool, n uint16) {
	t.Helper()
	raw, sig, err := e.certify(protected, n)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.pub.Verify(raw, sig); err != nil {
		t.Fatal(err)
	}
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil || !bytes.Equal(tpm2.Marshal(*a), raw) || !bytes.Equal(a.ExtraData.Buffer, e.challenge) || !bytes.Equal(a.QualifiedSigner.Buffer, e.signer) {
		t.Fatal("wrong statement, signer or challenge", err)
	}
	if n == 0 {
		info, err := a.Attested.NVDigest()
		digest := sha512.Sum384(e.data)
		if err != nil || !bytes.Equal(info.IndexName.Buffer, e.index.Name.Buffer) || !bytes.Equal(info.NVDigest.Buffer, digest[:]) {
			t.Fatal("wrong NV digest or Name", err)
		}
		return
	}
	info, err := a.Attested.NV()
	if err != nil || info.Offset != 0 || !bytes.Equal(info.IndexName.Buffer, e.index.Name.Buffer) || !bytes.Equal(info.NVContents.Buffer, e.data[:n]) {
		t.Fatal("wrong NV range or Name", err)
	}
}

func TestMLDSANVCertifyBoundary(t *testing.T) {
	e := newNVEvidence(t, true)
	maxFrame := int(tpmPropertyValue(t, e.device, uint32(tpm2.TPMPTMaxResponseSize)))
	saved, err := (tpm2.ContextSave{SaveHandle: e.key.Handle}).Execute(e.link)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("AK context %d bytes, blob %d", len(tpm2.Marshal(saved.Context)), len(saved.Context.ContextBlob.Buffer))
	for _, tc := range []struct {
		name      string
		protected bool
	}{{"password", false}, {"protected", true}} {
		t.Run(tc.name, func(t *testing.T) {
			// A one-byte selection keeps the same attestation type and fixed-width signature.
			e.check(t, tc.protected, 1)
			fit := maxFrame - e.link.response + 1
			if fit <= 0 || fit >= len(e.data) {
				t.Fatalf("unexpected capacity %d", fit)
			}
			e.check(t, tc.protected, uint16(fit))
			if e.link.response != maxFrame {
				t.Fatalf("response %d, want %d", e.link.response, maxFrame)
			}
			t.Logf("selection %d bytes, request %d, response %d", fit, e.link.request, e.link.response)
			_, _, err := e.certify(tc.protected, uint16(fit+1))
			kemRC(t, err, 0x3d5)
			if e.link.response != 10 {
				t.Fatalf("refusal frame %d", e.link.response)
			}
			e.check(t, tc.protected, 0)
			t.Logf("digest retry response %d bytes", e.link.response)
		})
	}
}

type changedReaderMAC struct{ transport.TPM }

func (l changedReaderMAC) Send(cmd []byte) ([]byte, error) {
	out, err := l.TPM.Send(cmd)
	if err == nil && tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:])) == tpm2.TPMCCNVCertify && len(out) > 10 {
		// The second authorization ends the frame, outside the signed statement.
		out[len(out)-1] ^= 1
	}
	return out, err
}

func TestMLDSANVCertifyReaderAuth(t *testing.T) {
	e := newNVEvidence(t, false)
	certify := func(link transport.TPM) ([]byte, []byte, error) {
		signer := tpm2.AuthHandle{Handle: e.key.Handle, Name: e.key.Name, Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptInOut))}
		reader := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16)}
		return mldsa65.NVCertify(link, signer, reader, e.index, e.challenge, 16, 7)
	}
	if raw, sig, err := certify(changedReaderMAC{e.link}); err == nil || raw != nil || sig != nil {
		t.Fatal("returned evidence despite an altered second authorization")
	}
	raw, sig, err := certify(e.link)
	if err != nil || e.pub.Verify(raw, sig) != nil {
		t.Fatal("two-session retry", err)
	}
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](raw)
	if err != nil {
		t.Fatal(err)
	}
	info, err := a.Attested.NV()
	if err != nil || info.Offset != 7 || !bytes.Equal(info.NVContents.Buffer, e.data[7:23]) {
		t.Fatal("wrong offset or contents", err)
	}
}

func BenchmarkMLDSANVCertify(b *testing.B) {
	for _, tc := range []struct {
		name             string
		trace, protected bool
	}{
		{"password", false, false}, {"password/trace", true, false}, {"protected", false, true}, {"protected/trace", true, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			e := newNVEvidence(b, tc.trace)
			for range 8 {
				if _, _, err := e.certify(tc.protected, 512); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportAllocs()
			for b.Loop() {
				if _, _, err := e.certify(tc.protected, 512); err != nil {
					b.Fatal(err)
				}
			}
			page, err := e.device.TraceAfter(0, 8)
			if tc.trace {
				if err != nil || len(page.Records) != 8 || !page.Expired {
					b.Fatalf("trace records=%d, expired=%t, err=%v", len(page.Records), page.Expired, err)
				}
			} else if !errors.Is(err, inspect.ErrDisabled) {
				b.Fatal("expected disabled trace", err)
			}
			b.ReportMetric(float64(len(page.Records)), "records")
		})
	}
}
