package conformance_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
)

func TestContextRestoresIndependentSequences(t *testing.T) {
	for _, kind := range []string{"hash", "event", "HMAC"} {
		t.Run(kind, func(t *testing.T) {
			s := openBasicPlatform(t, tpmsim.WithMaxObjects(4))
			tr := s.Transport()
			secret, key := []byte("sequence-auth"), []byte("synthetic keyed hash material")
			alg := tpm2.TPMAlgSHA256
			var h tpm2.TPMHandle
			if kind == "HMAC" {
				obj := keyedHashCreateLoaded(t, tr, keyedHashParent(t, tr), keyedHashTemplate(alg, false), nil, key)
				start, err := (tpm2.HmacStart{
					Handle: keyedHashAuth(obj, nil), Auth: tpm2.TPM2BAuth{Buffer: secret}, HashAlg: alg,
				}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				h = start.SequenceHandle
				if _, err := (tpm2.FlushContext{FlushHandle: obj.ObjectHandle}).Execute(tr); err != nil {
					t.Fatal(err)
				}
			} else {
				if kind == "event" {
					alg = tpm2.TPMAlgNull
				}
				start, err := (tpm2.HashSequenceStart{
					Auth: tpm2.TPM2BAuth{Buffer: secret}, HashAlg: alg,
				}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				h = start.SequenceHandle
			}

			// More input than fits in a single context, ending mid-block.
			block := bytes.Repeat([]byte("measured"), 103)
			for range 7 {
				if _, err := (tpm2.SequenceUpdate{
					SequenceHandle: sequenceTestAuth(h, secret), Buffer: tpm2.TPM2BMaxBuffer{Buffer: block},
				}).Execute(tr); err != nil {
					t.Fatal(err)
				}
			}
			saved, err := (tpm2.ContextSave{SaveHandle: h}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if saved.Context.SavedHandle != tpm2.TPMIDHSavedSequence || saved.Context.Hierarchy != tpm2.TPMRHNull {
				t.Fatal("wrong saved sequence identity")
			}
			load := tpm2.ContextLoad{Context: saved.Context}
			loaded, err := load.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if loaded.LoadedHandle == h {
				t.Fatal("restore replaced the original")
			}

			// Changing the suffix on each copy also checks the saved first-block
			// decision. A one-byte first block by itself could not issue a ticket.
			for i, handle := range []tpm2.TPMHandle{h, loaded.LoadedHandle} {
				tail := []byte{byte(i)}
				input := append(bytes.Repeat(block, 7), tail...)
				if kind == "event" {
					rc, params := sequenceTestSend(t, s, sequenceTestEventFrame(tpm2.TPMRHNull, handle, secret, tail))
					if rc != 0 {
						t.Fatalf("event RC %#x", rc)
					}
					digests := sequenceTestParseDigests(t, params)
					if len(digests) != 4 {
						t.Fatalf("restored %d banks", len(digests))
					}
					for _, d := range digests {
						if !bytes.Equal(d.Digest, sequenceTestDigest(d.HashAlg, input)) {
							t.Errorf("changed event bank %#x", d.HashAlg)
						}
					}
					continue
				}
				r, err := (tpm2.SequenceComplete{
					SequenceHandle: sequenceTestAuth(handle, secret),
					Buffer:         tpm2.TPM2BMaxBuffer{Buffer: tail}, Hierarchy: tpm2.TPMRHOwner,
				}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				want := sequenceTestDigest(alg, input)
				if kind == "HMAC" {
					want = keyedHashMAC(alg, key, input)
				}
				if !bytes.Equal(r.Result.Buffer, want) {
					t.Error("wrong sequence digest")
				}
				if (len(r.Validation.Digest.Buffer) > 0) != (kind == "hash") {
					t.Error("wrong ticket eligibility")
				}
			}
		})
	}
}

func TestPublicContextRefusalPreservesSlot(t *testing.T) {
	s := openBasicPlatform(t, tpmsim.WithMaxObjects(2))
	tr := s.Transport()
	primary, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := (tpm2.LoadExternal{InPublic: primary.OutPublic, Hierarchy: tpm2.TPMRHNull}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := (tpm2.ContextSave{SaveHandle: pub.ObjectHandle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	load := tpm2.ContextLoad{Context: saved.Context}
	if _, err := load.Execute(tr); !errors.Is(err, tpm2.TPMRCObjectMemory) {
		t.Fatalf("full device: %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: pub.ObjectHandle}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	wrong := load
	wrong.Context.SavedHandle = tpm2.TPMIDHSavedSequence
	if _, err := wrong.Execute(tr); !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("wrong context kind: %v", err)
	}
	loaded, err := load.Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	read, err := (tpm2.ReadPublic{ObjectHandle: loaded.LoadedHandle}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read.Name.Buffer, pub.Name.Buffer) || !bytes.Equal(read.QualifiedName.Buffer, pub.Name.Buffer) {
		t.Fatal("changed public identity")
	}
	_, err = (tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{Handle: loaded.LoadedHandle, Name: pub.Name, Auth: tpm2.PasswordAuth(nil)},
		Digest:    tpm2.TPM2BDigest{Buffer: make([]byte, 32)}, InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}).Execute(tr)
	if !errors.Is(err, tpm2.TPMRCAuthUnavailable) {
		t.Fatalf("restored public-only key: %v", err)
	}
}
