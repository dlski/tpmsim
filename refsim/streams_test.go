package refsim

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func streamDigest(alg tpm2.TPMAlgID, data []byte) []byte {
	switch alg {
	case tpm2.TPMAlgSHA1:
		d := sha1.Sum(data)
		return d[:]
	case tpm2.TPMAlgSHA256:
		d := sha256.Sum256(data)
		return d[:]
	case tpm2.TPMAlgSHA384:
		d := sha512.Sum384(data)
		return d[:]
	case tpm2.TPMAlgSHA512:
		d := sha512.Sum512(data)
		return d[:]
	}
	return nil
}

func streamHMAC(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

func streamHMACKey(t *testing.T, tr transport.TPM, password, key []byte) tpm2.AuthHandle {
	t.Helper()
	primary, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("CreatePrimary: %v", err)
	}
	parent := tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}
	pub := tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM: true, FixedParent: true, UserWithAuth: true,
			NoDA: true, SignEncrypt: true,
		},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
			Scheme: tpm2.TPMTKeyedHashScheme{
				Scheme: tpm2.TPMAlgHMAC,
				Details: tpm2.NewTPMUSchemeKeyedHash(tpm2.TPMAlgHMAC,
					&tpm2.TPMSSchemeHMAC{HashAlg: tpm2.TPMAlgSHA256}),
			},
		}),
	}
	created, err := (tpm2.Create{
		ParentHandle: parent,
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: password},
			Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: key}),
		}},
		InPublic: tpm2.New2B(pub),
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Create HMAC key: %v", err)
	}
	loaded, err := (tpm2.Load{
		ParentHandle: parent,
		InPrivate:    created.OutPrivate,
		InPublic:     created.OutPublic,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Load HMAC key: %v", err)
	}
	return tpm2.AuthHandle{
		Handle: loaded.ObjectHandle,
		Name:   loaded.Name,
		Auth:   tpm2.PasswordAuth(password),
	}
}

func streamSeqAuth(handle tpm2.TPMIDHObject, password []byte) tpm2.AuthHandle {
	return tpm2.AuthHandle{Handle: tpm2.TPMHandle(handle), Auth: tpm2.PasswordAuth(password)}
}

func streamWantParamRC(t *testing.T, err error, want tpm2.TPMRC, param int) {
	t.Helper()
	var detail tpm2.TPMFmt1Error
	if !errors.Is(err, want) || !errors.As(err, &detail) {
		t.Fatalf("error = %v, want %v on parameter %d", err, want, param)
	}
	if ok, got := detail.Parameter(); !ok || got != param {
		t.Fatalf("error = %v, want parameter %d", err, param)
	}
}

func TestStreamKeyedHashHMAC(t *testing.T) {
	const passwordText = "stream-hmac-password"
	password := []byte(passwordText)
	key := []byte("synthetic-stream-hmac-key")
	data := bytes.Repeat([]byte("stream-hmac-input-"), 40)

	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			keyObj := streamHMACKey(t, tr, password, key)
			want := streamHMAC(key, data)

			t.Run("HMAC", func(t *testing.T) {
				for _, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgSHA256, tpm2.TPMAlgNull} {
					rsp, err := (tpm2.Hmac{
						Handle:  keyObj,
						Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
						HashAlg: alg,
					}).Execute(tr)
					if err != nil {
						t.Fatalf("HMAC(%#x): %v", alg, err)
					}
					if !bytes.Equal(rsp.OutHMAC.Buffer, want) {
						t.Fatalf("HMAC(%#x) = %x, want %x", alg, rsp.OutHMAC.Buffer, want)
					}
				}
				_, err := (tpm2.Hmac{
					Handle:  keyObj,
					Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
					HashAlg: tpm2.TPMAlgSHA1,
				}).Execute(tr)
				streamWantParamRC(t, err, tpm2.TPMRCValue, 2)
				rsp, err := (tpm2.Hmac{
					Handle:  keyObj,
					Buffer:  tpm2.TPM2BMaxBuffer{Buffer: data},
					HashAlg: tpm2.TPMAlgSHA256,
				}).Execute(tr)
				if err != nil || !bytes.Equal(rsp.OutHMAC.Buffer, want) {
					t.Fatalf("HMAC after refusal = %x, %v; want %x", rsp, err, want)
				}
			})

			t.Run("HMAC_Start", func(t *testing.T) {
				seqPassword := []byte("stream-sequence-password")
				start, err := (tpm2.HmacStart{
					Handle:  keyObj,
					Auth:    tpm2.TPM2BAuth{Buffer: seqPassword},
					HashAlg: tpm2.TPMAlgNull,
				}).Execute(tr)
				if err != nil {
					t.Fatalf("HMAC_Start: %v", err)
				}
				seq := streamSeqAuth(start.SequenceHandle, seqPassword)
				for _, chunk := range [][]byte{data[:333], data[333:560]} {
					if _, err := (tpm2.SequenceUpdate{
						SequenceHandle: seq,
						Buffer:         tpm2.TPM2BMaxBuffer{Buffer: chunk},
					}).Execute(tr); err != nil {
						t.Fatalf("HMAC SequenceUpdate: %v", err)
					}
				}
				done, err := (tpm2.SequenceComplete{
					SequenceHandle: seq,
					Buffer:         tpm2.TPM2BMaxBuffer{Buffer: data[560:]},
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
					t.Fatalf("HMAC SequenceComplete ticket = %+v, want null hierarchy and empty digest", done.Validation)
				}
				_, err = (tpm2.SequenceUpdate{
					SequenceHandle: seq,
					Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("after")},
				}).Execute(tr)
				if !errors.Is(err, tpm2.TPMRCReferenceH0) {
					t.Fatalf("HMAC SequenceUpdate after completion: %v, want TPM_RC_REFERENCE_H0", err)
				}
			})
		})
	}
}

func TestStreamHashSequence(t *testing.T) {
	const passwordText = "stream-hash-password"
	password := []byte(passwordText)
	data := bytes.Repeat([]byte("stream-hash-input-"), 50)

	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			start, err := (tpm2.HashSequenceStart{
				Auth:    tpm2.TPM2BAuth{Buffer: password},
				HashAlg: tpm2.TPMAlgSHA256,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("HashSequenceStart: %v", err)
			}
			seq := streamSeqAuth(start.SequenceHandle, password)
			for _, chunk := range [][]byte{data[:300], data[300:600]} {
				if _, err := (tpm2.SequenceUpdate{
					SequenceHandle: seq,
					Buffer:         tpm2.TPM2BMaxBuffer{Buffer: chunk},
				}).Execute(tr); err != nil {
					t.Fatalf("SequenceUpdate: %v", err)
				}
			}
			done, err := (tpm2.SequenceComplete{
				SequenceHandle: seq,
				Buffer:         tpm2.TPM2BMaxBuffer{Buffer: data[600:]},
				Hierarchy:      tpm2.TPMRHOwner,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("SequenceComplete: %v", err)
			}
			want := sha256.Sum256(data)
			if !bytes.Equal(done.Result.Buffer, want[:]) {
				t.Fatalf("sequence digest = %x, want %x", done.Result.Buffer, want[:])
			}
			hashed, err := (tpm2.Hash{
				Data:      tpm2.TPM2BMaxBuffer{Buffer: data},
				HashAlg:   tpm2.TPMAlgSHA256,
				Hierarchy: tpm2.TPMRHOwner,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("Hash: %v", err)
			}
			if done.Validation.Tag != hashed.Validation.Tag ||
				done.Validation.Hierarchy != hashed.Validation.Hierarchy ||
				!bytes.Equal(done.Validation.Digest.Buffer, hashed.Validation.Digest.Buffer) {
				t.Fatalf("sequence ticket = %+v, Hash ticket = %+v", done.Validation, hashed.Validation)
			}

			// A refused update must leave the sequence at its previous state.
			retry, err := (tpm2.HashSequenceStart{
				Auth:    tpm2.TPM2BAuth{Buffer: password},
				HashAlg: tpm2.TPMAlgSHA256,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("HashSequenceStart retry: %v", err)
			}
			retrySeq := streamSeqAuth(retry.SequenceHandle, password)
			_, err = (tpm2.SequenceUpdate{
				SequenceHandle: retrySeq,
				Buffer:         tpm2.TPM2BMaxBuffer{Buffer: make([]byte, 1025)},
			}).Execute(tr)
			streamWantParamRC(t, err, tpm2.TPMRCSize, 1)
			final := []byte("tail-after-refusal")
			done, err = (tpm2.SequenceComplete{
				SequenceHandle: retrySeq,
				Buffer:         tpm2.TPM2BMaxBuffer{Buffer: final},
				Hierarchy:      tpm2.TPMRHOwner,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("SequenceComplete after refusal: %v", err)
			}
			if got := sha256.Sum256(final); !bytes.Equal(done.Result.Buffer, got[:]) {
				t.Fatalf("digest after refused update = %x, want %x", done.Result.Buffer, got[:])
			}
		})
	}
}

func streamActivePCR16Selection(t *testing.T, tr transport.TPM) []tpm2.TPMSPCRSelection {
	t.Helper()
	capRsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapPCRs,
		Property:      0,
		PropertyCount: 16,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(PCRs): %v", err)
	}
	assigned, err := capRsp.CapabilityData.Data.AssignedPCR()
	if err != nil {
		t.Fatalf("GetCapability(PCRs) data: %v", err)
	}
	var out []tpm2.TPMSPCRSelection
	for _, bank := range assigned.PCRSelections {
		if len(bank.PCRSelect) <= 2 || bank.PCRSelect[2]&1 == 0 {
			continue
		}
		out = append(out, tpm2.TPMSPCRSelection{Hash: bank.Hash, PCRSelect: []byte{0, 0, 1}})
	}
	if len(out) < 2 {
		t.Fatalf("active PCR16 banks = %d, want multi-bank", len(out))
	}
	return out
}

func streamReadPCR16(t *testing.T, tr transport.TPM, sel []tpm2.TPMSPCRSelection) map[tpm2.TPMAlgID][]byte {
	t.Helper()
	selection := tpm2.TPMLPCRSelection{PCRSelections: sel}
	rsp, err := (tpm2.PCRRead{PCRSelectionIn: selection}).Execute(tr)
	if err != nil {
		t.Fatalf("PCR_Read: %v", err)
	}
	if !bytes.Equal(tpm2.Marshal(rsp.PCRSelectionOut), tpm2.Marshal(selection)) {
		t.Fatalf("PCR_Read selection = %+v, want %+v", rsp.PCRSelectionOut, selection)
	}
	if len(rsp.PCRValues.Digests) != len(sel) {
		t.Fatalf("PCR_Read returned %d digests, want %d", len(rsp.PCRValues.Digests), len(sel))
	}
	out := make(map[tpm2.TPMAlgID][]byte, len(sel))
	for i, bank := range sel {
		out[bank.Hash] = append([]byte(nil), rsp.PCRValues.Digests[i].Buffer...)
	}
	return out
}

func streamEventComplete(t *testing.T, tr transport.TPM, pcr tpm2.TPMHandle, seq tpm2.TPMIDHObject, password, data []byte) (uint32, []tpm2.TPMTHA) {
	t.Helper()
	rc, body := sendCommand(t, tr, tpm2.TPMCCEventSequenceComplete,
		[]tpm2.TPMHandle{pcr, seq},
		[]tpm2.TPMSAuthCommand{
			{Handle: tpm2.TPMRSPW},
			{Handle: tpm2.TPMRSPW, Authorization: tpm2.TPM2BData{Buffer: password}},
		}, tpm2.Marshal(tpm2.TPM2BMaxBuffer{Buffer: data}))
	if rc != 0 {
		return rc, nil
	}
	// Two empty password responses follow the sized parameter area.
	if len(body) < 14 || int(binary.BigEndian.Uint32(body)) != len(body)-14 {
		t.Fatalf("malformed EventSequenceComplete response: %x", body)
	}
	body = body[4 : len(body)-10]
	return 0, streamParseDigests(t, body)
}

func streamParseDigests(t *testing.T, body []byte) []tpm2.TPMTHA {
	t.Helper()
	if len(body) < 4 {
		t.Fatalf("digest list has %d bytes: %x", len(body), body)
	}
	count := int(binary.BigEndian.Uint32(body[:4]))
	off := 4
	out := make([]tpm2.TPMTHA, 0, count)
	for i := 0; i < count; i++ {
		if len(body)-off < 2 {
			t.Fatalf("digest %d lacks algorithm: %x", i, body)
		}
		alg := tpm2.TPMAlgID(binary.BigEndian.Uint16(body[off : off+2]))
		off += 2
		size := len(streamDigest(alg, nil))
		if size == 0 || len(body)-off < size {
			t.Fatalf("digest %d alg %#x size %d leaves %d bytes", i, alg, size, len(body)-off)
		}
		out = append(out, tpm2.TPMTHA{HashAlg: alg, Digest: append([]byte(nil), body[off:off+size]...)})
		off += size
	}
	if off != len(body) {
		t.Fatalf("digest list has %d trailing bytes: %x", len(body)-off, body[off:])
	}
	return out
}

func TestStreamEventSequence(t *testing.T) {
	const passwordText = "stream-event-password"
	password := []byte(passwordText)
	data := bytes.Repeat([]byte("stream-event-input-"), 100)

	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)

			// A hash sequence cannot be completed as an event sequence.
			hashStart, err := (tpm2.HashSequenceStart{
				Auth:    tpm2.TPM2BAuth{Buffer: password},
				HashAlg: tpm2.TPMAlgSHA256,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("HashSequenceStart: %v", err)
			}
			// EventSequenceComplete on a hash sequence reports the second handle.
			if rc, _ := streamEventComplete(t, tr, tpm2.TPMRHNull, hashStart.SequenceHandle, password, []byte("bad")); rc != uint32(tpm2.TPMRCMode)|0x200 {
				t.Fatalf("EventSequenceComplete on hash sequence rc=0x%x, want 0x%x", rc, uint32(tpm2.TPMRCMode)|0x200)
			}
			hashDone, err := (tpm2.SequenceComplete{
				SequenceHandle: streamSeqAuth(hashStart.SequenceHandle, password),
				Buffer:         tpm2.TPM2BMaxBuffer{Buffer: []byte("hash-body")},
				Hierarchy:      tpm2.TPMRHOwner,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("SequenceComplete after refusals: %v", err)
			}
			wantHash := sha256.Sum256([]byte("hash-body"))
			if !bytes.Equal(hashDone.Result.Buffer, wantHash[:]) {
				t.Fatalf("hash digest after refusals = %x, want %x", hashDone.Result.Buffer, wantHash[:])
			}

			start, err := (tpm2.HashSequenceStart{
				Auth:    tpm2.TPM2BAuth{Buffer: password},
				HashAlg: tpm2.TPMAlgNull,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("HashSequenceStart event: %v", err)
			}
			seq := streamSeqAuth(start.SequenceHandle, password)
			for _, chunk := range [][]byte{data[:1000], data[1000:1200]} {
				if _, err := (tpm2.SequenceUpdate{
					SequenceHandle: seq,
					Buffer:         tpm2.TPM2BMaxBuffer{Buffer: chunk},
				}).Execute(tr); err != nil {
					t.Fatalf("event SequenceUpdate: %v", err)
				}
			}
			sel := streamActivePCR16Selection(t, tr)
			before := streamReadPCR16(t, tr, sel)
			rc, digests := streamEventComplete(t, tr, 16, start.SequenceHandle, password, data[1200:])
			if rc != 0 {
				t.Fatalf("EventSequenceComplete rc=0x%x", rc)
			}
			if len(digests) != len(sel) {
				t.Fatalf("EventSequenceComplete returned %d banks, want %d", len(digests), len(sel))
			}
			byAlg := make(map[tpm2.TPMAlgID][]byte, len(digests))
			for _, got := range digests {
				if _, ok := before[got.HashAlg]; !ok {
					t.Fatalf("EventSequenceComplete returned inactive bank %#x", got.HashAlg)
				}
				want := streamDigest(got.HashAlg, data)
				if want == nil || !bytes.Equal(got.Digest, want) {
					t.Fatalf("event bank %#x digest = %x, want %x", got.HashAlg, got.Digest, want)
				}
				byAlg[got.HashAlg] = got.Digest
			}
			after := streamReadPCR16(t, tr, sel)
			for _, bank := range sel {
				eventDigest, ok := byAlg[bank.Hash]
				if !ok {
					t.Fatalf("event completion omitted active bank %#x", bank.Hash)
				}
				extended := append(append([]byte(nil), before[bank.Hash]...), eventDigest...)
				want := streamDigest(bank.Hash, extended)
				if !bytes.Equal(after[bank.Hash], want) {
					t.Fatalf("PCR16 bank %#x = %x, want %x", bank.Hash, after[bank.Hash], want)
				}
			}
		})
	}
}
