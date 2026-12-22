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

// An owner delegates a specific operation to a signing authority. Check the
// approval, then actually use the resulting session in EvictControl.
func TestApprovedOwnerPolicy(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			authority, err := (tpm2.LoadExternal{
				Hierarchy: tpm2.TPMRHOwner, InPublic: tpm2.New2B(signedECCPublic(t, &signer.PublicKey)),
			}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			ref := []byte("persist-test-key")
			first := policyStateHash(make([]byte, 32), policyCCBytes(tpm2.TPMCCPolicyAuthorize), authority.Name.Buffer)
			ownerPolicy := policyStateHash(first[:], ref)
			params := tpm2.Marshal(tpm2.TPM2BDigest{Buffer: ownerPolicy[:]})
			params = binary.BigEndian.AppendUint16(params, uint16(tpm2.TPMAlgSHA256))
			hierarchyRaw(t, tr, tpm2.TPMCCSetPrimaryPolicy, tpm2.TPMRHOwner, params)

			key, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			session, closeSession, err := tpm2.PolicySession(tr, tpm2.TPMAlgSHA256, 16)
			if err != nil {
				t.Fatal(err)
			}
			defer closeSession()
			approvePersistence(t, tr, authority, signer, session.Handle(), ref)
			if got := readPolicyStateDigest(t, tr, session.Handle()); got != ownerPolicy {
				t.Fatalf("approved digest %x, want %x", got, ownerPolicy)
			}

			const slot tpm2.TPMHandle = 0x81000020
			persist := tpm2.EvictControl{
				Auth:             tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: session},
				ObjectHandle:     tpm2.NamedHandle{Handle: key.ObjectHandle, Name: key.Name},
				PersistentHandle: slot,
			}
			if _, err := persist.Execute(tr); err != nil {
				t.Fatalf("persist with approved policy: %v", err)
			}
			// A successful authorization resets the policy. Reusing the
			// session without reapproval must fail before checking the slot.
			if got := readPolicyStateDigest(t, tr, session.Handle()); got != ([32]byte{}) {
				t.Fatal("policy digest was not reset after use")
			}
			if _, err := persist.Execute(tr); !errors.Is(err, tpm2.TPMRCPolicyFail) {
				t.Fatalf("reuse without approval: %v", err)
			}
			persist.Auth = tpm2.TPMRHOwner
			if _, err := persist.Execute(tr); !errors.Is(err, tpm2.TPMRCNVDefined) {
				t.Fatalf("occupied slot: %v", err)
			}
			if _, err := (tpm2.FlushContext{FlushHandle: key.ObjectHandle}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			checkBootName(t, tr, slot, key.Name.Buffer)
			if _, err := (tpm2.EvictControl{
				Auth: tpm2.TPMRHOwner, ObjectHandle: tpm2.NamedHandle{Handle: slot, Name: key.Name}, PersistentHandle: slot,
			}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			_, err = (tpm2.ReadPublic{ObjectHandle: slot}).Execute(tr)
			wantHandleErrorAt(t, err, 1)
		})
	}
}

func approvePersistence(t *testing.T, tr transport.TPM, authority *tpm2.LoadExternalResponse, signer *ecdsa.PrivateKey, ps tpm2.TPMHandle, ref []byte) {
	t.Helper()
	if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: tpm2.TPMCCEvictControl}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	approved := readPolicyStateDigest(t, tr, ps)
	digest := sha256.Sum256(append(approved[:], ref...))
	verified, err := (tpm2.VerifySignature{
		KeyHandle: tpm2.NamedHandle{Handle: authority.ObjectHandle, Name: authority.Name},
		Digest:    tpm2.TPM2BDigest{Buffer: digest[:]}, Signature: signedSign(t, signer, digest[:]),
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	ticket := verified.Validation
	if ticket.Tag != tpm2.TPMSTVerified || ticket.Hierarchy != tpm2.TPMRHOwner || len(ticket.Digest.Buffer) == 0 {
		t.Fatal("missing verified owner ticket")
	}
	approve := tpm2.PolicyAuthorize{
		PolicySession: ps, ApprovedPolicy: tpm2.TPM2BDigest{Buffer: approved[:]},
		PolicyRef: tpm2.TPM2BDigest{Buffer: ref}, KeySign: authority.Name, CheckTicket: ticket,
	}
	// A different reference is outside this approval. A refusal must leave
	// the original policy available for the correct reference.
	wrong := approve
	wrong.PolicyRef.Buffer = bytes.Clone(ref)
	wrong.PolicyRef.Buffer[0] ^= 1
	_, err = wrong.Execute(tr)
	wantValueAtParameter(t, err, 4)
	if got := readPolicyStateDigest(t, tr, ps); got != approved {
		t.Fatal("refusal changed the policy")
	}
	if _, err := approve.Execute(tr); err != nil {
		t.Fatalf("PolicyAuthorize: %v", err)
	}
}
