package refsim

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func nvOpsDefine(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, attrs tpm2.TPMANV, size uint16) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: attrs, DataSize: size,
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub),
	}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: requireNVPublic(t, tr, idx, attrs, size)}}
}

func nvOpsRead(t *testing.T, tr transport.TPM, named tpm2.NamedHandle, size uint16) []byte {
	t.Helper()
	rsp, err := (tpm2.NVRead{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: size,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_Read(0x%x): %v", uint32(named.Handle), err)
	}
	return rsp.Data.Buffer
}

func nvOpsPasswordCall(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, auth, idx tpm2.TPMHandle, params []byte) tpm2.TPMRC {
	t.Helper()
	return authResult(t, tr, cc,
		[]tpm2.TPMHandle{auth, idx},
		[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}},
		params)
}

func nvOpsExtendRC(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, data []byte) tpm2.TPMRC {
	t.Helper()
	params := binary.BigEndian.AppendUint16(nil, uint16(len(data)))
	params = append(params, data...)
	return nvOpsPasswordCall(t, tr, tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, idx, params)
}

func nvOpsSetBitsRC(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, bits uint64) tpm2.TPMRC {
	t.Helper()
	params := binary.BigEndian.AppendUint64(nil, bits)
	return nvOpsPasswordCall(t, tr, tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, idx, params)
}

// TestNVOperationsExtend checks byte extension, Written/Name transitions, and
// refusal without mutation for NV_Extend on each engine.
func TestNVOperationsExtend(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const idx = tpm2.TPMHandle(0x01500410)
			attrs := tpm2.TPMANV{
				NT:        tpm2.TPMNTExtend,
				OwnerRead: true, OwnerWrite: true,
				AuthRead: true, AuthWrite: true, NoDA: true,
			}
			named := nvOpsDefine(t, tr, idx, attrs, 32)
			initialName := bytes.Clone(named.Name.Buffer)

			if rc := nvOpsExtendRC(t, tr, idx, []byte("abc")); rc != 0 {
				t.Fatalf("NV_Extend first: %v", rc)
			}
			want1 := sha256.Sum256(append(make([]byte, 32), []byte("abc")...))
			written := attrs
			written.Written = true
			name1 := requireNVPublic(t, tr, idx, written, 32)
			named.Name = tpm2.TPM2BName{Buffer: name1}
			if bytes.Equal(name1, initialName) {
				t.Error("first NV_Extend did not change the NV Name")
			}
			if got := nvOpsRead(t, tr, named, 32); !bytes.Equal(got, want1[:]) {
				t.Fatalf("after first extend = %x, want %x", got, want1)
			}

			if rc := nvOpsExtendRC(t, tr, idx, []byte("def")); rc != 0 {
				t.Fatalf("NV_Extend second: %v", rc)
			}
			want2 := sha256.Sum256(append(bytes.Clone(want1[:]), []byte("def")...))
			if name2 := requireNVPublic(t, tr, idx, written, 32); !bytes.Equal(name2, name1) {
				t.Error("second NV_Extend changed the NV Name")
			}
			if got := nvOpsRead(t, tr, named, 32); !bytes.Equal(got, want2[:]) {
				t.Fatalf("after second extend = %x, want %x", got, want2)
			}

			// Trailing parameter bytes are refused with full TPM_RC_SIZE and
			// leave the digest and public Name unchanged.
			trailing := binary.BigEndian.AppendUint16(nil, 1)
			trailing = append(trailing, 'x', 0x99)
			if rc := nvOpsPasswordCall(t, tr, tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, idx, trailing); uint32(rc) != uint32(tpm2.TPMRCSize) {
				t.Fatalf("NV_Extend trailing parameter: rc=0x%x, want 0x%x", uint32(rc), uint32(tpm2.TPMRCSize))
			}
			if name := requireNVPublic(t, tr, idx, written, 32); !bytes.Equal(name, name1) {
				t.Error("refused NV_Extend changed the NV Name")
			}
			if got := nvOpsRead(t, tr, named, 32); !bytes.Equal(got, want2[:]) {
				t.Errorf("NV data changed after refused extend: %x, want %x", got, want2)
			}
		})
	}
}

// TestNVOperationsSetBits checks big-endian bit accumulation, Written/Name
// transitions, and a full-RC refusal that leaves the index untouched.
func TestNVOperationsSetBits(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const idx = tpm2.TPMHandle(0x01500420)
			attrs := tpm2.TPMANV{
				NT:        tpm2.TPMNTBits,
				OwnerRead: true, OwnerWrite: true,
				AuthRead: true, AuthWrite: true, NoDA: true,
			}
			named := nvOpsDefine(t, tr, idx, attrs, 8)
			initialName := bytes.Clone(named.Name.Buffer)

			if rc := nvOpsSetBitsRC(t, tr, idx, 0xf0); rc != 0 {
				t.Fatalf("NV_SetBits first: %v", rc)
			}
			written := attrs
			written.Written = true
			name1 := requireNVPublic(t, tr, idx, written, 8)
			named.Name = tpm2.TPM2BName{Buffer: name1}
			if bytes.Equal(name1, initialName) {
				t.Error("first NV_SetBits did not change the NV Name")
			}
			want := []byte{0, 0, 0, 0, 0, 0, 0, 0xf0}
			if got := nvOpsRead(t, tr, named, 8); !bytes.Equal(got, want) {
				t.Fatalf("after first set bits = %x, want %x", got, want)
			}

			if rc := nvOpsSetBitsRC(t, tr, idx, 0x0f); rc != 0 {
				t.Fatalf("NV_SetBits second: %v", rc)
			}
			want = []byte{0, 0, 0, 0, 0, 0, 0, 0xff}
			if name2 := requireNVPublic(t, tr, idx, written, 8); !bytes.Equal(name2, name1) {
				t.Error("second NV_SetBits changed the NV Name")
			}
			if got := nvOpsRead(t, tr, named, 8); !bytes.Equal(got, want) {
				t.Fatalf("after second set bits = %x, want %x", got, want)
			}

			// A short parameter is refused with full TPM_RC_INSUFFICIENT on P1.
			short := []byte{0, 0, 0, 0, 0, 0, 0}
			wantRC := uint32(tpm2.TPMRCInsufficient) | 0x40 | (1 << 8)
			if rc := nvOpsPasswordCall(t, tr, tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, idx, short); uint32(rc) != wantRC {
				t.Fatalf("NV_SetBits short parameter: rc=0x%x, want 0x%x", uint32(rc), wantRC)
			}
			if name := requireNVPublic(t, tr, idx, written, 8); !bytes.Equal(name, name1) {
				t.Error("refused NV_SetBits changed the NV Name")
			}
			if got := nvOpsRead(t, tr, named, 8); !bytes.Equal(got, want) {
				t.Errorf("NV data changed after refused set bits: %x, want %x", got, want)
			}
		})
	}
}

// TestNVOperationsReadLock checks that NV_ReadLock sets READLOCKED, changes
// the NV Name, blocks NV_Read, is idempotent, and refuses without READ_STCLEAR.
func TestNVOperationsReadLock(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const idx = tpm2.TPMHandle(0x01500430)
			attrs := tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true,
				AuthRead: true, AuthWrite: true, ReadSTClear: true, NoDA: true,
			}
			named := nvOpsDefine(t, tr, idx, attrs, 8)
			payload := []byte("locks-ok")
			if _, err := (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
				Data: tpm2.TPM2BMaxNVBuffer{Buffer: payload},
			}).Execute(tr); err != nil {
				t.Fatalf("NV_Write: %v", err)
			}
			written := attrs
			written.Written = true
			writtenName := requireNVPublic(t, tr, idx, written, 8)
			named.Name = tpm2.TPM2BName{Buffer: writtenName}
			if got := nvOpsRead(t, tr, named, uint16(len(payload))); !bytes.Equal(got, payload) {
				t.Fatalf("NV_Read before lock = %q, want %q", got, payload)
			}

			if _, err := (tpm2.NVReadLock{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			}).Execute(tr); err != nil {
				t.Fatalf("NV_ReadLock: %v", err)
			}
			locked := written
			locked.ReadLocked = true
			lockedName := requireNVPublic(t, tr, idx, locked, 8)
			named.Name = tpm2.TPM2BName{Buffer: lockedName}
			if bytes.Equal(lockedName, writtenName) {
				t.Error("NV_ReadLock did not change the NV Name")
			}

			_, err := (tpm2.NVRead{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named, Size: uint16(len(payload)),
			}).Execute(tr)
			if !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Fatalf("NV_Read after read lock: %v, want TPM_RC_NV_LOCKED", err)
			}
			if _, err := (tpm2.NVReadLock{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
			}).Execute(tr); err != nil {
				t.Fatalf("repeated NV_ReadLock: %v", err)
			}
			if name := requireNVPublic(t, tr, idx, locked, 8); !bytes.Equal(name, lockedName) {
				t.Error("repeated NV_ReadLock changed the NV Name")
			}

			// An index without READ_STCLEAR is refused with full
			// TPM_RC_ATTRIBUTES on handle 2 and remains unlocked.
			const noLockIdx = tpm2.TPMHandle(0x01500431)
			noLockAttrs := tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true,
				AuthRead: true, AuthWrite: true, NoDA: true,
			}
			noLock := nvOpsDefine(t, tr, noLockIdx, noLockAttrs, 8)
			wantRC := uint32(tpm2.TPMRCAttributes) | (2 << 8)
			if rc := nvOpsPasswordCall(t, tr, tpm2.TPMCCNVReadLock, tpm2.TPMRHOwner, noLockIdx, nil); uint32(rc) != wantRC {
				t.Fatalf("NV_ReadLock without READ_STCLEAR: rc=0x%x, want 0x%x", uint32(rc), wantRC)
			}
			if name := requireNVPublic(t, tr, noLockIdx, noLockAttrs, 8); !bytes.Equal(name, noLock.Name.Buffer) {
				t.Error("refused NV_ReadLock changed the NV public area or Name")
			}
		})
	}
}

func nvOpsQualifiedPrimaryName(parent tpm2.TPMHandle, name []byte) []byte {
	data := binary.BigEndian.AppendUint32(nil, uint32(parent))
	data = append(data, name...)
	digest := sha256.Sum256(data)
	out := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA256))
	return append(out, digest[:]...)
}

// TestNVOperationsCertify checks NV_Certify contents and whole-index digest
// attestations, the signed attestation with standard crypto, the NV Name, and
// an uninitialized-index refusal for both signing algorithms on each engine.
func TestNVOperationsCertify(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const idx = tpm2.TPMHandle(0x01500440)
			attrs := tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true,
				AuthRead: true, AuthWrite: true, NoDA: true,
			}
			payload := []byte("0123456789abcdef")
			named := nvOpsDefine(t, tr, idx, attrs, uint16(len(payload)))
			if _, err := (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
				Data: tpm2.TPM2BMaxNVBuffer{Buffer: payload},
			}).Execute(tr); err != nil {
				t.Fatalf("NV_Write: %v", err)
			}
			written := attrs
			written.Written = true
			named.Name = tpm2.TPM2BName{Buffer: requireNVPublic(t, tr, idx, written, uint16(len(payload)))}

			var signerForRefusal tpm2.NamedHandle
			for _, alg := range []struct {
				name string
				alg  tpm2.TPMAlgID
			}{{"ecc", tpm2.TPMAlgECC}, {"rsa", tpm2.TPMAlgRSA}} {
				t.Run(alg.name, func(t *testing.T) {
					ak, err := (tpm2.CreatePrimary{
						PrimaryHandle: tpm2.TPMRHEndorsement,
						InPublic:      tpm2.New2B(akTemplate(alg.alg)),
					}).Execute(tr)
					if err != nil {
						t.Fatalf("CreatePrimary(%s): %v", alg.name, err)
					}
					signer := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
					if signerForRefusal.Handle == tpm2.TPMHandle(0) {
						signerForRefusal = signer
					}
					wantSigner := nvOpsQualifiedPrimaryName(tpm2.TPMRHEndorsement, ak.Name.Buffer)

					// Contents variant over a slice of the index.
					qual := []byte("qualifying-contents-" + alg.name)
					rsp, err := (tpm2.NVCertify{
						SignHandle:     signer,
						AuthHandle:     tpm2.TPMRHOwner,
						NVIndex:        named,
						QualifyingData: tpm2.TPM2BData{Buffer: qual},
						InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
						Size:           4,
						Offset:         2,
					}).Execute(tr)
					if err != nil {
						t.Fatalf("NV_Certify contents: %v", err)
					}
					attest, err := rsp.CertifyInfo.Contents()
					if err != nil {
						t.Fatalf("NV_Certify contents attestation: %v", err)
					}
					if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestNV {
						t.Fatalf("attestation magic/type = 0x%x/0x%x", uint32(attest.Magic), uint16(attest.Type))
					}
					if !bytes.Equal(attest.QualifiedSigner.Buffer, wantSigner) {
						t.Errorf("qualifiedSigner = %x, want %x", attest.QualifiedSigner.Buffer, wantSigner)
					}
					if !bytes.Equal(attest.ExtraData.Buffer, qual) {
						t.Errorf("extraData = %x, want %x", attest.ExtraData.Buffer, qual)
					}
					nv, err := attest.Attested.NV()
					if err != nil {
						t.Fatalf("attestation NV body: %v", err)
					}
					if !bytes.Equal(nv.IndexName.Buffer, named.Name.Buffer) {
						t.Errorf("indexName = %x, want NV Name %x", nv.IndexName.Buffer, named.Name.Buffer)
					}
					if nv.Offset != 2 || !bytes.Equal(nv.NVContents.Buffer, payload[2:6]) {
						t.Errorf("offset/contents = %d/%x, want 2/%x", nv.Offset, nv.NVContents.Buffer, payload[2:6])
					}
					sum := sha256.Sum256(rsp.CertifyInfo.Bytes())
					signedEvidenceVerify(t, ak, alg.alg, sum[:], rsp.Signature)

					// Whole-index digest variant.
					qual = []byte("qualifying-digest-" + alg.name)
					rsp, err = (tpm2.NVCertify{
						SignHandle:     signer,
						AuthHandle:     tpm2.TPMRHOwner,
						NVIndex:        named,
						QualifyingData: tpm2.TPM2BData{Buffer: qual},
						InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
					}).Execute(tr)
					if err != nil {
						t.Fatalf("NV_Certify digest: %v", err)
					}
					attest, err = rsp.CertifyInfo.Contents()
					if err != nil {
						t.Fatalf("NV_Certify digest attestation: %v", err)
					}
					if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestNVDigest {
						t.Fatalf("digest attestation magic/type = 0x%x/0x%x", uint32(attest.Magic), uint16(attest.Type))
					}
					if !bytes.Equal(attest.QualifiedSigner.Buffer, wantSigner) ||
						!bytes.Equal(attest.ExtraData.Buffer, qual) {
						t.Error("digest attestation signer or extraData mismatch")
					}
					nvDigest, err := attest.Attested.NVDigest()
					if err != nil {
						t.Fatalf("attestation NV digest body: %v", err)
					}
					wantDigest := sha256.Sum256(payload)
					if !bytes.Equal(nvDigest.IndexName.Buffer, named.Name.Buffer) {
						t.Errorf("digest indexName = %x, want NV Name %x", nvDigest.IndexName.Buffer, named.Name.Buffer)
					}
					if !bytes.Equal(nvDigest.NVDigest.Buffer, wantDigest[:]) {
						t.Errorf("NVDigest = %x, want %x", nvDigest.NVDigest.Buffer, wantDigest)
					}
					sum = sha256.Sum256(rsp.CertifyInfo.Bytes())
					signedEvidenceVerify(t, ak, alg.alg, sum[:], rsp.Signature)
				})
			}

			const uninitIdx = tpm2.TPMHandle(0x01500441)
			uninit := nvOpsDefine(t, tr, uninitIdx, attrs, uint16(len(payload)))
			_, err := (tpm2.NVCertify{
				SignHandle: signerForRefusal,
				AuthHandle: tpm2.TPMRHOwner,
				NVIndex:    uninit,
				InScheme:   tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
				Size:       1,
			}).Execute(tr)
			if !errors.Is(err, tpm2.TPMRCNVUninitialized) {
				t.Fatalf("NV_Certify uninitialized index: %v, want TPM_RC_NV_UNINITIALIZED", err)
			}
			if name := requireNVPublic(t, tr, uninitIdx, attrs, uint16(len(payload))); !bytes.Equal(name, uninit.Name.Buffer) {
				t.Error("refused NV_Certify changed the NV public area or Name")
			}
		})
	}
}
