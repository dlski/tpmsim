package refsim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func signedAuthHash(nonceTPM, cpHashA, policyRef []byte, expiration int32) []byte {
	h := sha256.New()
	h.Write(nonceTPM)
	h.Write(binary.BigEndian.AppendUint32(nil, uint32(expiration)))
	h.Write(cpHashA)
	h.Write(policyRef)
	return h.Sum(nil)
}

func signedPolicyDigest(state []byte, authName, policyRef []byte) [32]byte {
	first := policyStateHash(state, policyCCBytes(tpm2.TPMCCPolicySigned), authName)
	return policyStateHash(first[:], policyRef)
}

func signedStartSession(t *testing.T, tr transport.TPM, typ tpm2.TPMSE) (tpm2.TPMHandle, []byte) {
	t.Helper()
	r, err := (tpm2.StartAuthSession{
		TPMKey:      tpm2.TPMRHNull,
		Bind:        tpm2.TPMRHNull,
		NonceCaller: tpm2.TPM2BNonce{Buffer: bytes.Repeat([]byte{0x31}, sha256.Size)},
		SessionType: typ,
		Symmetric:   tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
		AuthHash:    tpm2.TPMAlgSHA256,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("StartAuthSession(%v): %v", typ, err)
	}
	return r.SessionHandle, append([]byte(nil), r.NonceTPM.Buffer...)
}

func signedECCPublic(t *testing.T, pub *ecdsa.PublicKey) tpm2.TPMTPublic {
	t.Helper()
	point, err := pub.Bytes()
	if err != nil || len(point) != 65 {
		t.Fatalf("expected uncompressed P-256 point, length %d, error %v", len(point), err)
	}
	tmpl := akTemplate(tpm2.TPMAlgECC)
	tmpl.ObjectAttributes = tpm2.TPMAObject{SignEncrypt: true, UserWithAuth: true}
	tmpl.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
		X: tpm2.TPM2BECCParameter{Buffer: point[1:33]},
		Y: tpm2.TPM2BECCParameter{Buffer: point[33:]},
	})
	return tmpl
}

func signedSign(t *testing.T, priv *ecdsa.PrivateKey, digest []byte) tpm2.TPMTSignature {
	t.Helper()
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	const size = 32 // P-256
	return tpm2.TPMTSignature{
		SigAlg: tpm2.TPMAlgECDSA,
		Signature: tpm2.NewTPMUSignature(tpm2.TPMAlgECDSA, &tpm2.TPMSSignatureECC{
			Hash:       tpm2.TPMAlgSHA256,
			SignatureR: tpm2.TPM2BECCParameter{Buffer: r.FillBytes(make([]byte, size))},
			SignatureS: tpm2.TPM2BECCParameter{Buffer: s.FillBytes(make([]byte, size))},
		}),
	}
}

// go-tpm v0.9.8 has the PolicyTicket command code but no typed command.
func signedPolicyTicket(t *testing.T, tr transport.TPM, ps tpm2.TPMHandle, timeout, cpHashA, policyRef, authName []byte, ticket tpm2.TPMTTKAuth) error {
	t.Helper()
	var params []byte
	for _, b := range [][]byte{timeout, cpHashA, policyRef, authName} {
		params = binary.BigEndian.AppendUint16(params, uint16(len(b)))
		params = append(params, b...)
	}
	params = append(params, tpm2.Marshal(ticket)...)
	if rc := policyResult(t, tr, tpm2.TPMCCPolicyTicket, ps, params); rc != 0 {
		return rc
	}
	return nil
}

func TestSignedPolicyTicket(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)

			priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatalf("ecdsa.GenerateKey: %v", err)
			}
			key, err := (tpm2.LoadExternal{
				InPublic:  tpm2.New2B(signedECCPublic(t, &priv.PublicKey)),
				Hierarchy: tpm2.TPMRHOwner,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("LoadExternal: %v", err)
			}

			cpHashA := sha256.Sum256([]byte("signed-policy-cphash"))
			policyRef := []byte("signed-policy-ref")
			const expiration int32 = -30

			ps1, nonce := signedStartSession(t, tr, tpm2.TPMSEPolicy)
			sig := signedSign(t, priv, signedAuthHash(nonce, cpHashA[:], policyRef, expiration))
			resp, err := (tpm2.PolicySigned{
				AuthObject:    tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
				PolicySession: ps1,
				NonceTPM:      tpm2.TPM2BNonce{Buffer: nonce},
				CPHashA:       tpm2.TPM2BDigest{Buffer: cpHashA[:]},
				PolicyRef:     tpm2.TPM2BNonce{Buffer: policyRef},
				Expiration:    expiration,
				Auth:          sig,
			}).Execute(tr)
			if err != nil {
				t.Fatalf("PolicySigned: %v", err)
			}
			if len(resp.Timeout.Buffer) != 8 || binary.BigEndian.Uint64(resp.Timeout.Buffer)&(uint64(1)<<63) != 0 {
				t.Fatalf("timeout = %x, want 8 bytes without reset flag", resp.Timeout.Buffer)
			}
			ticket := resp.PolicyTicket
			if ticket.Tag != tpm2.TPMSTAuthSigned || ticket.Hierarchy != tpm2.TPMRHOwner || len(ticket.Digest.Buffer) == 0 {
				t.Fatalf("ticket = %+v, want non-empty AUTH_SIGNED owner ticket", ticket)
			}
			want := signedPolicyDigest(make([]byte, sha256.Size), key.Name.Buffer, policyRef)
			if got := readPolicyStateDigest(t, tr, ps1); got != want {
				t.Fatalf("PolicySigned digest = %x, want %x", got, want)
			}

			ps2 := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
			if err := signedPolicyTicket(t, tr, ps2, resp.Timeout.Buffer, cpHashA[:], policyRef, key.Name.Buffer, ticket); err != nil {
				t.Fatalf("PolicyTicket redemption: %v", err)
			}
			if got := readPolicyStateDigest(t, tr, ps2); got != want {
				t.Fatalf("PolicyTicket digest = %x, want %x", got, want)
			}

			tampered := ticket
			tampered.Digest.Buffer = append([]byte(nil), ticket.Digest.Buffer...)
			tampered.Digest.Buffer[0] ^= 0xff
			ps3 := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
			err = signedPolicyTicket(t, tr, ps3, resp.Timeout.Buffer, cpHashA[:], policyRef, key.Name.Buffer, tampered)
			var fe tpm2.TPMFmt1Error
			if !errors.Is(err, tpm2.TPMRCTicket) || !errors.As(err, &fe) {
				t.Fatalf("tampered PolicyTicket = %v, want TPM_RC_TICKET", err)
			}
			if ok, param := fe.Parameter(); !ok || param != 5 {
				t.Fatalf("tampered PolicyTicket parameter = %d (parameter=%t), want 5", param, ok)
			}
			if got := readPolicyStateDigest(t, tr, ps3); got != ([32]byte{}) {
				t.Fatalf("refused PolicyTicket changed digest to %x", got)
			}
		})
	}
}
