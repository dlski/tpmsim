package conformance_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func keyedHashTemplate(hashAlg tpm2.TPMAlgID, origin bool) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, SensitiveDataOrigin: origin,
			UserWithAuth: true, NoDA: true, SignEncrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{
				Scheme: tpm2.TPMAlgHMAC,
				Details: tpm2.NewTPMUSchemeKeyedHash(tpm2.TPMAlgHMAC,
					&tpm2.TPMSSchemeHMAC{HashAlg: hashAlg}),
			},
		}),
	}
}

func keyedHashSealedTemplate() tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{Scheme: tpm2.TPMAlgNull},
		}),
	}
}

func keyedHashHashNew(alg tpm2.TPMAlgID) func() hash.Hash {
	switch alg {
	case tpm2.TPMAlgSHA1:
		return sha1.New
	case tpm2.TPMAlgSHA256:
		return sha256.New
	case tpm2.TPMAlgSHA384:
		return sha512.New384
	case tpm2.TPMAlgSHA512:
		return sha512.New
	}
	return nil
}

func keyedHashMAC(alg tpm2.TPMAlgID, key, data []byte) []byte {
	m := hmac.New(keyedHashHashNew(alg), key)
	m.Write(data)
	return m.Sum(nil)
}

func keyedHashCreateLoaded(t *testing.T, tr transport.TPM, parent tpm2.NamedHandle,
	pub tpm2.TPMTPublic, password, keyData []byte) *tpm2.LoadResponse {
	t.Helper()
	sensitive := &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: password}}
	if keyData != nil {
		sensitive.Data = tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: keyData})
	} else {
		sensitive.Data = tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{})
	}
	cr, err := (tpm2.Create{
		ParentHandle: parent,
		InSensitive:  tpm2.TPM2BSensitiveCreate{Sensitive: sensitive},
		InPublic:     tpm2.New2B(pub),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create keyed-hash object: %v", err)
	}
	lr, err := (tpm2.Load{ParentHandle: parent, InPrivate: cr.OutPrivate, InPublic: cr.OutPublic}).Execute(tr)
	if err != nil {
		t.Fatalf("Load keyed-hash object: %v", err)
	}
	return lr
}

func keyedHashParent(t *testing.T, tr transport.TPM) tpm2.NamedHandle {
	t.Helper()
	p := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	return tpm2.NamedHandle{Handle: p.ObjectHandle, Name: p.Name}
}

func keyedHashAuth(obj *tpm2.LoadResponse, password []byte) tpm2.AuthHandle {
	return tpm2.AuthHandle{
		Handle: obj.ObjectHandle,
		Name:   obj.Name,
		Auth:   tpm2.PasswordAuth(password),
	}
}

func keyedHashSequenceAuth(handle tpm2.TPMIDHObject, password []byte) tpm2.AuthHandle {
	return tpm2.AuthHandle{
		Handle: tpm2.TPMHandle(handle),
		Auth:   tpm2.PasswordAuth(password),
	}
}

func keyedHashRawCommand(cc tpm2.TPMCC, handle tpm2.TPMHandle, password, params []byte) []byte {
	var auth []byte
	auth = binary.BigEndian.AppendUint32(auth, uint32(tpm2.TPMRSPW))
	auth = binary.BigEndian.AppendUint16(auth, 0) // nonceCaller
	auth = append(auth, 1)                        // continueSession
	auth = binary.BigEndian.AppendUint16(auth, uint16(len(password)))
	auth = append(auth, password...)

	var body []byte
	body = binary.BigEndian.AppendUint32(body, uint32(handle))
	body = binary.BigEndian.AppendUint32(body, uint32(len(auth)))
	body = append(body, auth...)
	body = append(body, params...)

	out := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
	out = binary.BigEndian.AppendUint32(out, uint32(10+len(body)))
	out = binary.BigEndian.AppendUint32(out, uint32(cc))
	return append(out, body...)
}

func keyedHashRawRC(t *testing.T, tr transport.TPM, frame []byte) uint32 {
	t.Helper()
	rsp, err := tr.Send(frame)
	if err != nil {
		t.Fatalf("raw Send: %v", err)
	}
	if len(rsp) < 10 {
		t.Fatalf("raw response has %d bytes: %x", len(rsp), rsp)
	}
	return binary.BigEndian.Uint32(rsp[6:10])
}

func TestKeyedHashHMACKnownMACAndStreaming(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("keyed-hash-hmac")))
	tr := s.Transport()
	parent := keyedHashParent(t, tr)

	key := []byte("caller-supplied-hmac-key-material")
	password := []byte("hmac-key-password")
	keyObj := keyedHashCreateLoaded(t, tr, parent, keyedHashTemplate(tpm2.TPMAlgSHA256, false), password, key)
	data := bytes.Repeat([]byte("authenticate-me-"), 40)
	want := keyedHashMAC(tpm2.TPMAlgSHA256, key, data)

	for _, inHash := range []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgNull} {
		rsp, err := (tpm2.Hmac{
			Handle:  keyedHashAuth(keyObj, password),
			Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
			HashAlg: inHash,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("HMAC with hash %#x: %v", inHash, err)
		}
		if !bytes.Equal(rsp.OutHMAC.Buffer, want) {
			t.Fatalf("HMAC with hash %#x = %x, want %x", inHash, rsp.OutHMAC.Buffer, want)
		}
	}
	if _, err := (tpm2.Hmac{
		Handle:  keyedHashAuth(keyObj, password),
		Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
		HashAlg: tpm2.TPMAlgSHA1,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCValue) {
		t.Fatalf("HMAC with mismatched hash: %v, want TPM_RC_VALUE", err)
	}

	seqPassword := []byte("hmac-sequence-password")
	start, err := (tpm2.HmacStart{
		Handle:  keyedHashAuth(keyObj, password),
		Auth:    tpm2.TPM2BAuth{Buffer: seqPassword},
		HashAlg: tpm2.TPMAlgNull,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HMAC_Start: %v", err)
	}
	seqAuth := keyedHashSequenceAuth(start.SequenceHandle, seqPassword)
	for _, chunk := range [][]byte{data[:333], data[333:510]} {
		if _, err := (tpm2.SequenceUpdate{
			SequenceHandle: seqAuth,
			Buffer:         tpm2.TPM2BMaxBuffer{Buffer: chunk},
		}).Execute(tr); err != nil {
			t.Fatalf("HMAC SequenceUpdate: %v", err)
		}
	}
	done, err := (tpm2.SequenceComplete{
		SequenceHandle: seqAuth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: data[510:]},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HMAC SequenceComplete: %v", err)
	}
	if !bytes.Equal(done.Result.Buffer, want) {
		t.Fatalf("streamed HMAC = %x, want %x", done.Result.Buffer, want)
	}
	if done.Validation.Tag != tpm2.TPMSTHashCheck || done.Validation.Hierarchy != tpm2.TPMRHNull ||
		len(done.Validation.Digest.Buffer) != 0 {
		t.Fatalf("HMAC SequenceComplete issued a ticket: %+v", done.Validation)
	}
	if _, err := (tpm2.SequenceUpdate{
		SequenceHandle: seqAuth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("after")},
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("HMAC sequence update after completion: %v, want TPM_RC_REFERENCE_H0", err)
	}
}

func TestKeyedHashHMACOtherHashesAndGeneratedKey(t *testing.T) {
	for _, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgSHA1, tpm2.TPMAlgSHA384, tpm2.TPMAlgSHA512} {
		name := fmt.Sprintf("%#x", uint16(alg))
		t.Run(name, func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithSeed([]byte("keyed-hash-hash-"+name)))
			tr := s.Transport()
			parent := keyedHashParent(t, tr)
			key := bytes.Repeat([]byte{byte(alg)}, 20)
			keyObj := keyedHashCreateLoaded(t, tr, parent, keyedHashTemplate(alg, false), nil, key)
			data := []byte("hash matrix data")
			rsp, err := (tpm2.Hmac{
				Handle:  keyedHashAuth(keyObj, nil),
				Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
				HashAlg: alg,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("HMAC %#x: %v", alg, err)
			}
			if want := keyedHashMAC(alg, key, data); !bytes.Equal(rsp.OutHMAC.Buffer, want) {
				t.Fatalf("HMAC %#x = %x, want %x", alg, rsp.OutHMAC.Buffer, want)
			}
		})
	}

	t.Run("generated-key", func(t *testing.T) {
		s := openBasicPlatform(t, tpmsim.WithSeed([]byte("keyed-hash-generated")))
		tr := s.Transport()
		parent := keyedHashParent(t, tr)
		keyObj := keyedHashCreateLoaded(t, tr, parent, keyedHashTemplate(tpm2.TPMAlgSHA256, true), nil, nil)
		data := []byte("generated key data")
		first, err := (tpm2.Hmac{
			Handle:  keyedHashAuth(keyObj, nil),
			Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
			HashAlg: tpm2.TPMAlgNull,
		}).Execute(tr)
		if err != nil {
			t.Fatalf("HMAC generated key: %v", err)
		}
		if len(first.OutHMAC.Buffer) != sha256.Size {
			t.Fatalf("generated key HMAC length %d, want %d", len(first.OutHMAC.Buffer), sha256.Size)
		}
		second, err := (tpm2.Hmac{
			Handle:  keyedHashAuth(keyObj, nil),
			Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
			HashAlg: tpm2.TPMAlgSHA256,
		}).Execute(tr)
		if err != nil || !bytes.Equal(first.OutHMAC.Buffer, second.OutHMAC.Buffer) {
			t.Fatalf("generated key HMAC not stable: %v, %x vs %x", err, first.OutHMAC.Buffer, second.OutHMAC.Buffer)
		}
	})
}

func TestKeyedHashHMACAuthTruncationAndSequenceSlots(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("keyed-hash-auth")), tpmsim.WithMaxObjects(3))
	tr := s.Transport()
	parent := keyedHashParent(t, tr)
	password := []byte("right-password")
	keyObj := keyedHashCreateLoaded(t, tr, parent, keyedHashTemplate(tpm2.TPMAlgSHA256, false), password, []byte("slot-key"))
	data := []byte("auth and truncation data")

	if _, err := (tpm2.Hmac{
		Handle:  keyedHashAuth(keyObj, []byte("wrong-password")),
		Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("HMAC wrong password: %v, want TPM_RC_BAD_AUTH", err)
	}
	if _, err := (tpm2.Hmac{
		Handle:  keyedHashAuth(keyObj, password),
		Buffer:  tpm2.TPM2BMaxBuffer{Buffer: make([]byte, 1025)},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("HMAC oversized buffer: %v, want TPM_RC_SIZE", err)
	}
	if _, err := (tpm2.HmacStart{
		Handle:  keyedHashAuth(keyObj, []byte("wrong-password")),
		Auth:    tpm2.TPM2BAuth{Buffer: []byte("seq")},
		HashAlg: tpm2.TPMAlgNull,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCBadAuth) {
		t.Fatalf("HMAC_Start wrong password: %v, want TPM_RC_BAD_AUTH", err)
	}
	if _, err := (tpm2.HmacStart{
		Handle:  keyedHashAuth(keyObj, password),
		Auth:    tpm2.TPM2BAuth{Buffer: make([]byte, 65)},
		HashAlg: tpm2.TPMAlgNull,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCSize) {
		t.Fatalf("HMAC_Start oversized auth: %v, want TPM_RC_SIZE", err)
	}

	// Truncated raw parameters must fail before any sequence handle is left behind.
	if rc := keyedHashRawRC(t, tr, keyedHashRawCommand(tpm2.TPMCCMAC,
		keyObj.ObjectHandle, password, []byte{0x00})); rc != uint32(tpm2.TPMRCCommandSize) {
		t.Fatalf("truncated HMAC rc=0x%x, want TPM_RC_COMMAND_SIZE", rc)
	}
	if rc := keyedHashRawRC(t, tr, keyedHashRawCommand(tpm2.TPMCCMACStart,
		keyObj.ObjectHandle, password, []byte{0x00, 0x04, 'a'})); rc != uint32(tpm2.TPMRCCommandSize) {
		t.Fatalf("truncated HMAC_Start rc=0x%x, want TPM_RC_COMMAND_SIZE", rc)
	}
	if _, err := (tpm2.Hmac{
		Handle:  keyedHashAuth(keyObj, password),
		Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr); err != nil {
		t.Fatalf("HMAC after rejected inputs: %v", err)
	}

	seqPassword := []byte("seq-password")
	wantSlot := tpm2.TPMIDHObject(0x80000002)
	start, err := (tpm2.HmacStart{
		Handle:  keyedHashAuth(keyObj, password),
		Auth:    tpm2.TPM2BAuth{Buffer: seqPassword},
		HashAlg: tpm2.TPMAlgNull,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HMAC_Start after rejected starts: %v", err)
	}
	if start.SequenceHandle != wantSlot {
		t.Fatalf("HMAC_Start handle = 0x%x, want 0x%x (rejected starts leaked a slot)", start.SequenceHandle, wantSlot)
	}
	seqAuth := keyedHashSequenceAuth(start.SequenceHandle, seqPassword)
	if _, err := (tpm2.SequenceComplete{
		SequenceHandle: seqAuth,
		Buffer:         tpm2.TPM2BMaxBuffer{Buffer: data},
		Hierarchy:      tpm2.TPMRHOwner,
	}).Execute(tr); err != nil {
		t.Fatalf("HMAC SequenceComplete: %v", err)
	}
	again, err := (tpm2.HmacStart{
		Handle:  keyedHashAuth(keyObj, password),
		Auth:    tpm2.TPM2BAuth{Buffer: seqPassword},
		HashAlg: tpm2.TPMAlgNull,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("HMAC_Start after completion: %v", err)
	}
	if again.SequenceHandle != wantSlot {
		t.Fatalf("HMAC_Start reused handle = 0x%x, want 0x%x", again.SequenceHandle, wantSlot)
	}
}

func TestKeyedHashHMACCrossTypeAndTemplates(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithSeed([]byte("keyed-hash-cross-type")), tpmsim.WithMaxObjects(6))
	tr := s.Transport()
	parent := keyedHashParent(t, tr)

	sealed := keyedHashCreateLoaded(t, tr, parent, keyedHashSealedTemplate(),
		[]byte("sealed-password"), []byte("sealed secret"))
	if _, err := (tpm2.Hmac{
		Handle:  keyedHashAuth(sealed, []byte("sealed-password")),
		Buffer:  tpm2.TPM2BMaxBuffer{Buffer: []byte("data")},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCKey) {
		t.Fatalf("HMAC with sealed data object: %v, want TPM_RC_KEY", err)
	}
	if _, err := (tpm2.HmacStart{
		Handle:  keyedHashAuth(sealed, []byte("sealed-password")),
		Auth:    tpm2.TPM2BAuth{Buffer: []byte("seq")},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCKey) {
		t.Fatalf("HMAC_Start with sealed data object: %v, want TPM_RC_KEY", err)
	}

	rsa := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.RSASRKTemplate)
	if _, err := (tpm2.Hmac{
		Handle:  tpm2.AuthHandle{Handle: rsa.ObjectHandle, Name: rsa.Name, Auth: tpm2.PasswordAuth(nil)},
		Buffer:  tpm2.TPM2BMaxBuffer{Buffer: []byte("data")},
		HashAlg: tpm2.TPMAlgSHA256,
	}).Execute(tr); !errors.Is(err, tpm2.TPMRCType) {
		t.Fatalf("HMAC with asymmetric key: %v, want TPM_RC_TYPE", err)
	}

	hmacKey := keyedHashCreateLoaded(t, tr, parent, keyedHashTemplate(tpm2.TPMAlgSHA256, false),
		[]byte("hmac-password"), []byte("hmac key material"))
	if rsp, err := (tpm2.Unseal{
		ItemHandle: keyedHashAuth(hmacKey, []byte("hmac-password")),
	}).Execute(tr); err == nil {
		t.Fatalf("Unseal returned HMAC key material: %x", rsp.OutData.Buffer)
	}

	if _, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(keyedHashTemplate(tpm2.TPMAlgSHA256, true)),
	}).Execute(tr); err == nil {
		t.Fatal("CreatePrimary accepted an HMAC key template")
	}

	base := func() tpm2.TPMTPublic { return keyedHashTemplate(tpm2.TPMAlgSHA256, false) }
	keyData := []byte("template key")
	badTemplates := []struct {
		name string
		pub  tpm2.TPMTPublic
		data []byte
	}{
		{"sign-clear", func() tpm2.TPMTPublic { p := base(); p.ObjectAttributes.SignEncrypt = false; return p }(), keyData},
		{"restricted", func() tpm2.TPMTPublic { p := base(); p.ObjectAttributes.Restricted = true; return p }(), keyData},
		{"decrypt", func() tpm2.TPMTPublic {
			p := base()
			p.ObjectAttributes.SignEncrypt = false
			p.ObjectAttributes.Decrypt = true
			return p
		}(), keyData},
		{"null-scheme", func() tpm2.TPMTPublic {
			p := base()
			p.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
				Scheme: tpm2.TPMTKeyedHashScheme{Scheme: tpm2.TPMAlgNull},
			})
			return p
		}(), keyData},
		{"unsupported-hash", keyedHashTemplate(tpm2.TPMAlgSHA3256, false), keyData},
		{"fixed-mismatch", func() tpm2.TPMTPublic {
			p := base()
			p.ObjectAttributes.FixedParent = false
			return p
		}(), keyData},
		{"origin-with-data", keyedHashTemplate(tpm2.TPMAlgSHA256, true), keyData},
		{"caller-without-data", keyedHashTemplate(tpm2.TPMAlgSHA256, false), nil},
		{"oversized-key", keyedHashTemplate(tpm2.TPMAlgSHA256, false), bytes.Repeat([]byte{1}, 65)},
	}
	for _, tc := range badTemplates {
		t.Run(tc.name, func(t *testing.T) {
			sensitive := &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: []byte("pw")}}
			if tc.data != nil {
				sensitive.Data = tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: tc.data})
			} else {
				sensitive.Data = tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{})
			}
			if _, err := (tpm2.Create{
				ParentHandle: parent,
				InSensitive:  tpm2.TPM2BSensitiveCreate{Sensitive: sensitive},
				InPublic:     tpm2.New2B(tc.pub),
			}).Execute(tr); err == nil {
				t.Fatalf("Create accepted invalid HMAC template %s", tc.name)
			}
		})
	}
}
