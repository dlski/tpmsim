// Copied into an independent Go module by tools/test-consumer.sh.
package consumer

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dlski/tpmsim/tpmaudit"
	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func TestConsumer(t *testing.T) {
	profile := tpmsim.DefaultProfile().WithPlatformCommands()
	device, err := tpmsim.NewBuilder().Profile(profile).Trace(4).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := device.Close(); err != nil {
			t.Error(err)
		}
	})
	if _, err := (tpm2.ReadClock{}).Execute(device.Transport()); err != nil {
		t.Fatal(err)
	}
	_, history, err := device.Capture(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Records) != 1 || history.Records[0].Kind != inspect.RecordCommand || history.Records[0].CommandName != "TPM2_ReadClock" {
		t.Fatal("missing ReadClock trace")
	}

	viewer := tpmaudit.Handler(device)
	for _, path := range []string{"/audit", "/audit/dm-sans.woff2", "/audit/capture"} {
		response := httptest.NewRecorder()
		viewer.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusOK || response.Body.Len() == 0 {
			t.Errorf("GET %s returned %d and %d bytes", path, response.Code, response.Body.Len())
		}
	}
}

func TestDigestConsumer(t *testing.T) {
	d, err := tpmsim.NewBuilder().WithDigestCommands().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	pub := tpm2.TPMTPublic{
		Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true, UserWithAuth: true, Restricted: true, SignEncrypt: true},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			CurveID: tpm2.TPMECCNistP256,
			Scheme:  tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgECDSA, Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256})},
		}),
		Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{}),
	}
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(pub)}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("consumer")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := digest.Sign(tr, key, nil, h.OutHash.Buffer, &h.Validation)
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := digest.Verify(tr, key, h.OutHash.Buffer, *sig)
	if err != nil {
		t.Fatal(err)
	}
	if ticket.Hierarchy != tpm2.TPMRHEndorsement || ticket.Hash != tpm2.TPMAlgSHA256 || len(ticket.HMAC) == 0 {
		t.Fatal("expected verification ticket from the key hierarchy")
	}
}

func TestMLDSAConsumer(t *testing.T) {
	d, err := tpmsim.NewBuilder().WithMLKEM().WithMLDSA().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	ak, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B()}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	pub, err := mldsa65.Parse(ak.OutPublic)
	if err != nil {
		t.Fatal(err)
	}
	read, err := (tpm2.ReadPublic{ObjectHandle: key.Handle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	selection := tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
		{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{128, 0, 0}},
	}}
	pcr, err := (tpm2.PCRRead{PCRSelectionIn: selection}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	want := sha512.Sum384(pcr.PCRValues.Digests[0].Buffer)
	for _, link := range []transport.TPM{tr, transport.FromReadWriter(d.RW())} {
		for attempt := 0; attempt < 2; attempt++ {
			nonce := make([]byte, 32)
			rand.Read(nonce)
			session := tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptInOut))
			statement, sig, err := mldsa65.Quote(link, key, session, nonce, selection)
			if err != nil {
				t.Fatal(err)
			}
			if err := pub.Verify(statement, sig); err != nil {
				t.Fatal(err)
			}
			a, err := tpm2.Unmarshal[tpm2.TPMSAttest](statement)
			if err != nil || !bytes.Equal(tpm2.Marshal(*a), statement) ||
				!bytes.Equal(a.QualifiedSigner.Buffer, read.QualifiedName.Buffer) || !bytes.Equal(a.ExtraData.Buffer, nonce) {
				t.Fatal("wrong statement, signer or challenge", err)
			}
			q, err := a.Attested.Quote()
			if err != nil || !bytes.Equal(tpm2.Marshal(q.PCRSelect), tpm2.Marshal(selection)) || !bytes.Equal(q.PCRDigest.Buffer, want[:]) {
				t.Fatal("wrong PCR selection or digest", err)
			}
			if attempt == 0 {
				statement[len(statement)-1] ^= 1
				if pub.Verify(statement, sig) == nil {
					t.Fatal("accepted altered PCR digest")
				}
			}
		}
	}
}
