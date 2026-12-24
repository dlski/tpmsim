package tpmsim

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

func TestResponseSizeMatchesWire(t *testing.T) {
	for _, tc := range []struct {
		name             string
		session          authSession
		secret, password bool
	}{
		{"password", authSession{handle: tpm2.TPMRSPW}, false, false},
		{"empty policy", authSession{}, false, false},
		{"policy password", authSession{auth: []byte("pw")}, true, true},
		{"protected", authSession{attrs: encryptParam}, true, false},
		{"auth replaced", authSession{includeAuth: true, responseAuthValue: []byte("new")}, false, false},
		{"request MAC", authSession{auth: make([]byte, 48)}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s TPM
			a := tc.session
			if a.handle != tpm2.TPMRSPW {
				a.handle = 0x03000000
				a.attrs |= 1
				a.responseNonce = make([]byte, 32)
				sess := &session{Handle: a.handle, Hash: tpm2.TPMAlgSHA384, NonceTPM: make([]byte, 32)}
				sess.Assertions.Password = tc.password
				if tc.secret {
					sess.SessionKey = []byte("test")
				}
				s.startup.sessions.install(a.handle, sess)
			}
			c := &cmdCtx{sessions: []authSession{{handle: tpm2.TPMRSPW}, a}}
			handles, params := make([]byte, 4), make([]byte, 117)
			// Measure the actual encoding on a separate session table.
			var peer TPM
			if orig := s.startup.sessions.lookup(a.handle); orig != nil {
				clone := *orig
				peer.startup.sessions.install(a.handle, &clone)
			}
			actual := okResponse(true, handles, params, peer.responseAuth(c, params))
			s.profile.frames.response = len(actual)
			if err := s.checkResponseSize(c, len(handles)+len(params)); err != nil {
				t.Fatal(err)
			}
			s.profile.frames.response--
			if err := s.checkResponseSize(c, len(handles)+len(params)); rcOf(err) != tpm2.TPMRCSize {
				t.Fatalf("one byte over: %v", err)
			}
		})
	}
}

func TestResponseLimitBeforePrimaryInstall(t *testing.T) {
	s := nvCertTestOpen(t, true, "response-primary")
	cmd := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}
	limit := s.profile.frames.response
	s.profile.frames.response = 128
	if _, err := cmd.Execute(s.Transport()); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("oversize primary: %v", err)
	}
	if len(s.startup.objects.entries) != 0 {
		t.Fatal("failed primary consumed a slot")
	}
	s.profile.frames.response = limit
	rsp, err := cmd.Execute(s.Transport())
	if err != nil || rsp.ObjectHandle != 0x80000000 {
		t.Fatalf("retry: %v, %v", rsp, err)
	}
}

func TestResponseLimitBeforeAuditClear(t *testing.T) {
	s := commandAuditOpen(t)
	signer := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplate(tpm2.TPMAlgECC))
	digest := bytes.Repeat([]byte{7}, 32)
	s.startup.commandAuditDigest = bytes.Clone(digest)
	var w wire.Writer
	w.TPM2B(nil)
	w.U16(uint16(tpm2.TPMAlgNull))
	limit := s.profile.frames.response
	s.profile.frames.response = 128
	r := commandAuditCall(t, s, tpm2.TPMCCGetCommandAuditDigest, []tpm2.TPMHandle{tpm2.TPMRHEndorsement, signer.Handle}, 2, w.Bytes())
	if r.rc != uint32(tpm2.TPMRCSize) || !bytes.Equal(s.startup.commandAuditDigest, digest) {
		t.Fatalf("rc=%#x, digest=%x", r.rc, s.startup.commandAuditDigest)
	}
	s.profile.frames.response = limit
	got := commandAuditRead(t, s, signer.Handle)
	if !bytes.Equal(got.digest, digest) || len(s.startup.commandAuditDigest) != 0 {
		t.Fatal("retry did not return then clear the original digest")
	}
}

func TestNVCertifyResponseBoundary(t *testing.T) {
	s := nvCertTestOpen(t, true, "response-nv")
	ak := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplate(tpm2.TPMAlgECC))
	idx := tpm2.TPMHandle(0x01500100)
	data := bytes.Repeat([]byte{1}, 512)
	n := nvCertTestDefine(t, s, idx, tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, NoDA: true}, 512, data)
	read := func(size uint16) commandAuditReply {
		return commandAuditCall(t, s, tpm2.TPMCCNVCertify, []tpm2.TPMHandle{ak.Handle, tpm2.TPMRHOwner, idx}, 2, nvCertTestParams(nil, tpm2.TPMAlgNull, 0, size, 0))
	}
	r := read(512)
	if r.rc != 0 {
		t.Fatalf("initial rc=%#x", r.rc)
	}
	s.profile.frames.response = 10 + 4 + len(r.body) + 2*5
	if got := read(512); got.rc != 0 {
		t.Fatalf("exact fit rc=%#x", got.rc)
	}
	// Replacing one password session adds a 16-byte nonce and a SHA-256 MAC.
	protected := tpm2.NVCertify{
		SignHandle: tpm2.AuthHandle{Handle: ak.Handle, Name: tpm2.TPM2BName{Buffer: ak.Name},
			Auth: tpm2.HMAC(tpm2.TPMAlgSHA256, 16, tpm2.AESEncryption(128, tpm2.EncryptOut))},
		AuthHandle: tpm2.TPMRHOwner,
		NVIndex:    tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: nvName(n)}},
		Size:       512,
	}
	s.profile.frames.response += 16 + 32
	rsp, err := protected.Execute(s.Transport())
	if err != nil {
		t.Fatalf("protected exact fit: %v", err)
	}
	nvCertTestVerifySignature(t, ak, rsp.CertifyInfo.Bytes(), tpm2.Marshal(rsp.Signature), tpm2.TPMAlgSHA256)
	s.profile.frames.response -= 16 + 32
	s.profile.frames.response--
	if got := read(512); got.rc != uint32(wire.Format1(tpm2.TPMRCSize, 1, 3)) {
		t.Fatalf("one byte over rc=%#x", got.rc)
	}
	got := read(0)
	if got.rc != 0 {
		t.Fatalf("digest rc=%#x", got.rc)
	}
	typ, _, _, _, attest, sig := nvCertTestParseAttest(t, got.body)
	if typ != tpm2.TPMSTAttestNVDigest {
		t.Fatalf("digest variant %#x", typ)
	}
	nvCertTestVerifySignature(t, ak, attest, sig, tpm2.TPMAlgSHA256)
}

func TestAttestationSignsStatementWithSignatureHash(t *testing.T) {
	s := nvCertTestOpen(t, true, "attestation-message")
	ak := nvCertTestCreatePrimary(t, s, nvCertTestAKTemplate(tpm2.TPMAlgECC))
	sc, err := attestScheme(ak.Public, tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, 2)
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the signing boundary independently from classical scheme selection.
	sc.dataHash = tpm2.TPMAlgSHA384
	var w wire.Writer
	s.wAttest(&w, tpm2.TPMSTAttestQuote, ak, []byte("challenge"))
	if err := s.writeQuotePCRs(&w, tpm2.TPMLPCRSelection{}, sc.dataHash); err != nil {
		t.Fatal(err)
	}
	out, err := s.signAttestation(ak, sc, w.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, body, attest, sig := nvCertTestParseAttest(t, out)
	r := wire.NewReader(body)
	if r.U32() != 0 || len(r.TPM2B()) != 48 || !bytes.Equal(w.Bytes(), attest) {
		t.Fatal("attested data or signed statement changed")
	}
	nvCertTestVerifySignature(t, ak, attest, sig, tpm2.TPMAlgSHA256)
}

func TestResponseLimitBeforeSequenceCompletion(t *testing.T) {
	s := nvCertTestOpen(t, true, "response-sequence")
	for _, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgNull} {
		obj, err := s.addSequence(alg, nil)
		if err != nil {
			t.Fatal(err)
		}
		part := []byte("last block")
		var params wire.Writer
		params.TPM2B(part)
		cc := tpm2.TPMCCSequenceComplete
		handles := []tpm2.TPMHandle{obj.Handle}
		if alg == tpm2.TPMAlgNull {
			cc = tpm2.TPMCCEventSequenceComplete
			handles = []tpm2.TPMHandle{7, obj.Handle}
		} else {
			params.U32(uint32(tpm2.TPMRHOwner))
		}
		run := func() commandAuditReply {
			return commandAuditCall(t, s, cc, handles, len(handles), params.Bytes())
		}
		before := s.startup.pcr.generation()
		limit := s.profile.frames.response
		s.profile.frames.response = 64
		if got := run(); got.rc != uint32(tpm2.TPMRCSize) || s.lookupObject(obj.Handle) != obj || s.startup.pcr.generation() != before {
			t.Fatalf("rejected completion %#x changed sequence or PCRs, rc=%#x", cc, got.rc)
		}
		s.profile.frames.response = limit
		got := run()
		want := sha256.Sum256(part)
		if got.rc != 0 || s.lookupObject(obj.Handle) != nil || !bytes.Contains(got.body, want[:]) {
			t.Fatalf("retry %#x should hash the final block once, rc=%#x", cc, got.rc)
		}
	}
}
