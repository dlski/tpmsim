package refsim

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func TestSigningBounds(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			checkSigningBounds(t, stateEngine(t, engine), 0x1d5)
		})
	}
}

// The pinned fwTPM omits the parameter number on the first input's SIZE.
func checkSigningBounds(t *testing.T, tr transport.TPM, firstSize uint32) {
	t.Helper()
	ak := signedEvidenceAK(t, tr, tpm2.TPMAlgECC)
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	scheme := tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}
	check := func(label string, err error, want uint32) {
		t.Helper()
		if rc := peerRC(t, err); rc != want {
			t.Fatalf("%s: got %#x want %#x", label, rc, want)
		}
	}

	h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("data")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	check("Hash", err, 0)
	sign := tpm2.Sign{KeyHandle: key, Digest: h.OutHash, InScheme: scheme, Validation: h.Validation}
	sign.Digest.Buffer = make([]byte, 65)
	_, err = sign.Execute(tr)
	check("Sign digest", err, firstSize)
	sign.Digest = h.OutHash
	sign.Validation.Digest.Buffer = make([]byte, 65)
	_, err = sign.Execute(tr)
	check("Sign ticket", err, 0x3d5)
	sign.Validation = h.Validation
	signed, err := sign.Execute(tr)
	check("Sign retry", err, 0)
	signedEvidenceVerify(t, ak, tpm2.TPMAlgECC, h.OutHash.Buffer, signed.Signature)

	const idx = tpm2.TPMHandle(0x01500440)
	nv := nvOpsDefine(t, tr, idx, tpm2.TPMANV{OwnerWrite: true, OwnerRead: true, NoDA: true}, 2)
	_, err = (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: nv, Data: tpm2.TPM2BMaxNVBuffer{Buffer: []byte("ab")}}).Execute(tr)
	check("NV_Write", err, 0)
	nv = variableNVInventoryNamed(t, tr, idx)
	for _, n := range []int{66, 67, 32} {
		q := tpm2.TPM2BData{Buffer: bytes.Repeat([]byte{0x51}, n)}
		var want uint32
		if n > 66 {
			want = firstSize
		}
		verify := func(info tpm2.TPM2BAttest, sig tpm2.TPMTSignature) {
			t.Helper()
			raw, att := signedEvidenceAttest(t, info)
			if !bytes.Equal(att.ExtraData.Buffer, q.Buffer) {
				t.Fatalf("lost qualifying data at length %d", n)
			}
			sum := sha256.Sum256(raw)
			signedEvidenceVerify(t, ak, tpm2.TPMAlgECC, sum[:], sig)
		}

		quote, err := (tpm2.Quote{SignHandle: key, QualifyingData: q, InScheme: scheme}).Execute(tr)
		check("Quote", err, want)
		if err == nil {
			verify(quote.Quoted, quote.Signature)
		}
		cert, err := (tpm2.Certify{ObjectHandle: key, SignHandle: key, QualifyingData: q, InScheme: scheme}).Execute(tr)
		check("Certify", err, want)
		if err == nil {
			verify(cert.CertifyInfo, cert.Signature)
		}
		creation, err := (tpm2.CertifyCreation{
			ObjectHandle: key, SignHandle: key, QualifyingData: q, InScheme: scheme,
			CreationHash: ak.CreationHash, CreationTicket: ak.CreationTicket,
		}).Execute(tr)
		check("CertifyCreation", err, want)
		if err == nil {
			verify(creation.CertifyInfo, creation.Signature)
		}
		certNV, err := (tpm2.NVCertify{
			SignHandle: key, AuthHandle: tpm2.TPMRHOwner, NVIndex: nv, QualifyingData: q, InScheme: scheme, Size: 2,
		}).Execute(tr)
		check("NV_Certify", err, want)
		if err == nil {
			verify(certNV.CertifyInfo, certNV.Signature)
		}
	}
}
