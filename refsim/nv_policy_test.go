package refsim

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func nvPolicyDefine(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle, attrs tpm2.TPMANV, data []byte) tpm2.NamedHandle {
	t.Helper()
	pub := tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
		Attributes: attrs, DataSize: uint16(len(data)),
	}
	if _, err := (tpm2.NVDefineSpace{
		AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub),
	}).Execute(tr); err != nil {
		t.Fatalf("NV_DefineSpace(0x%x): %v", uint32(idx), err)
	}
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	named := tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
	if _, err := (tpm2.NVWrite{
		AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
		Data: tpm2.TPM2BMaxNVBuffer{Buffer: data},
	}).Execute(tr); err != nil {
		t.Fatalf("NV_Write(0x%x): %v", uint32(idx), err)
	}
	rsp, err = (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic after write(0x%x): %v", uint32(idx), err)
	}
	named.Name = rsp.NVName
	return named
}

func nvPolicyArgHash(operand []byte, offset uint16, op tpm2.TPMEO) []byte {
	h := sha256.New()
	h.Write(operand)
	h.Write(binary.BigEndian.AppendUint16(nil, offset))
	h.Write(binary.BigEndian.AppendUint16(nil, uint16(op)))
	return h.Sum(nil)
}

// go-tpm v0.9.8 has the command code but no typed PolicyCounterTimer.
func nvPolicyCounterTimer(t *testing.T, tr transport.TPM, sess tpm2.TPMHandle, operand []byte, offset uint16, op tpm2.TPMEO) tpm2.TPMRC {
	t.Helper()
	params := binary.BigEndian.AppendUint16(nil, uint16(len(operand)))
	params = append(params, operand...)
	params = binary.BigEndian.AppendUint16(params, offset)
	params = binary.BigEndian.AppendUint16(params, uint16(op))
	return policyResult(t, tr, tpm2.TPMCCPolicyCounterTimer, sess, params)
}

func TestNVPolicyDecisions(t *testing.T) {
	attrs := tpm2.TPMANV{
		OwnerRead: true, OwnerWrite: true,
		AuthRead: true, AuthWrite: true, NoDA: true,
	}
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			zero := [32]byte{}

			t.Run("PolicyNV", func(t *testing.T) {
				const idx = tpm2.TPMHandle(0x01500030)
				nv := nvPolicyDefine(t, tr, idx, attrs, []byte{0x11, 0x22, 0x33, 0x44})
				sess := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				defer func() { (tpm2.FlushContext{FlushHandle: sess}).Execute(tr) }()

				operand := []byte{0x33, 0x44}
				offset := uint16(2)
				op := tpm2.TPMEOEq
				if _, err := (tpm2.PolicyNV{
					AuthHandle: tpm2.TPMRHOwner, NVIndex: nv, PolicySession: sess,
					OperandB: tpm2.TPM2BOperand{Buffer: operand}, Offset: offset, Operation: op,
				}).Execute(tr); err != nil {
					t.Fatalf("PolicyNV: %v", err)
				}
				want := policyStateHash(zero[:], policyCCBytes(tpm2.TPMCCPolicyNV),
					nvPolicyArgHash(operand, offset, op), nv.Name.Buffer)
				got := readPolicyStateDigest(t, tr, sess)
				if got != want {
					t.Fatalf("PolicyNV digest = %x, want %x", got, want)
				}

				_, err := (tpm2.PolicyNV{
					AuthHandle: tpm2.TPMRHOwner, NVIndex: nv, PolicySession: sess,
					OperandB: tpm2.TPM2BOperand{Buffer: []byte{0x33, 0x45}},
					Offset:   offset, Operation: op,
				}).Execute(tr)
				if !errors.Is(err, tpm2.TPMRCPolicy) {
					t.Fatalf("mismatched PolicyNV = %v, want TPM_RC_POLICY", err)
				}
				if after := readPolicyStateDigest(t, tr, sess); after != got {
					t.Fatalf("refused PolicyNV changed digest from %x to %x", got, after)
				}
			})

			t.Run("PolicyAuthorizeNV", func(t *testing.T) {
				const idx = tpm2.TPMHandle(0x01500031)
				approved := policyStateHash(zero[:],
					policyCCBytes(tpm2.TPMCCPolicyCommandCode), policyCCBytes(tpm2.TPMCCGetRandom))
				content := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMAlgSHA256))
				content = append(content, approved[:]...)
				nv := nvPolicyDefine(t, tr, idx, attrs, content)

				sess := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				defer func() { (tpm2.FlushContext{FlushHandle: sess}).Execute(tr) }()
				if _, err := (tpm2.PolicyCommandCode{
					PolicySession: sess, Code: tpm2.TPMCCGetRandom,
				}).Execute(tr); err != nil {
					t.Fatalf("PolicyCommandCode: %v", err)
				}
				if got := readPolicyStateDigest(t, tr, sess); got != approved {
					t.Fatalf("approved policy digest = %x, want %x", got, approved)
				}
				if _, err := (tpm2.PolicyAuthorizeNV{
					AuthHandle: tpm2.TPMRHOwner, NVIndex: nv, PolicySession: sess,
				}).Execute(tr); err != nil {
					t.Fatalf("PolicyAuthorizeNV: %v", err)
				}
				want := policyStateHash(zero[:],
					policyCCBytes(tpm2.TPMCCPolicyAuthorizeNV), nv.Name.Buffer)
				if got := readPolicyStateDigest(t, tr, sess); got != want {
					t.Fatalf("PolicyAuthorizeNV digest = %x, want %x", got, want)
				}

				denied := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				defer func() { (tpm2.FlushContext{FlushHandle: denied}).Execute(tr) }()
				before := readPolicyStateDigest(t, tr, denied)
				_, err := (tpm2.PolicyAuthorizeNV{
					AuthHandle: tpm2.TPMRHOwner, NVIndex: nv, PolicySession: denied,
				}).Execute(tr)
				if !errors.Is(err, tpm2.TPMRCValue) {
					t.Fatalf("unapproved PolicyAuthorizeNV = %v, want TPM_RC_VALUE", err)
				}
				if after := readPolicyStateDigest(t, tr, denied); after != before {
					t.Fatalf("refused PolicyAuthorizeNV changed digest from %x to %x", before, after)
				}
			})

			t.Run("PolicyCounterTimer", func(t *testing.T) {
				sess := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
				defer func() { (tpm2.FlushContext{FlushHandle: sess}).Execute(tr) }()

				// Offset 24 is the safe flag in TPMS_TIME_INFO.
				operand := []byte{1}
				offset := uint16(24)
				op := tpm2.TPMEOEq
				if rc := nvPolicyCounterTimer(t, tr, sess, operand, offset, op); rc != tpm2.TPMRCSuccess {
					t.Fatalf("PolicyCounterTimer: %v", rc)
				}
				want := policyStateHash(zero[:], policyCCBytes(tpm2.TPMCCPolicyCounterTimer),
					nvPolicyArgHash(operand, offset, op))
				got := readPolicyStateDigest(t, tr, sess)
				if got != want {
					t.Fatalf("PolicyCounterTimer digest = %x, want %x", got, want)
				}

				if rc := nvPolicyCounterTimer(t, tr, sess, []byte{0}, offset, op); rc != tpm2.TPMRCPolicy {
					t.Fatalf("mismatched PolicyCounterTimer = %v, want TPM_RC_POLICY", rc)
				}
				if after := readPolicyStateDigest(t, tr, sess); after != got {
					t.Fatalf("refused PolicyCounterTimer changed digest from %x to %x", got, after)
				}
			})
		})
	}
}
