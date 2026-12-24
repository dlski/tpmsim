package refsim

import (
	"bytes"
	"crypto/sha256"
	"os"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func TestFWTPMDigest(t *testing.T) {
	bin := os.Getenv("TPMSIM_FWTPM")
	if bin == "" {
		t.Skip("set TPMSIM_FWTPM to the pinned fwTPM server")
	}
	d, err := tpmsim.NewBuilder().WithDigestCommands().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	t.Run("tpmsim", func(t *testing.T) { checkDigestPeer(t, d.Transport(), false) })
	t.Run("wolfTPM", func(t *testing.T) { checkDigestPeer(t, startFWTPM(t, bin), true) })
}

func checkDigestPeer(t *testing.T, tr transport.TPM, wolf bool) {
	wantMissing, wantMismatch, wantBytes := uint32(0x3e0), uint32(0x3db), 64
	if wolf {
		wantMissing, wantMismatch, wantBytes = 0xa0, 0x9b, 32
	}
	for _, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgECC, tpm2.TPMAlgRSA} {
		ak := signedEvidenceAK(t, tr, alg)
		key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
		approved := make([]byte, 32)
		ref := []byte("digest approval")
		message := append(bytes.Clone(approved), ref...)
		sum := sha256.Sum256(message)
		h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: message}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
		if err != nil || !bytes.Equal(h.OutHash.Buffer, sum[:]) {
			t.Fatal("Hash", err)
		}

		_, err = digest.Sign(tr, key, nil, sum[:], nil)
		missing := peerRC(t, err)
		sig, err := digest.Sign(tr, key, nil, sum[:], &h.Validation)
		if err != nil {
			t.Fatalf("SignDigest after %#x: %v", missing, err)
		}
		signedEvidenceVerify(t, ak, alg, sum[:], *sig)
		changed := sum
		changed[0] ^= 1
		_, err = digest.Verify(tr, key, changed[:], *sig)
		mismatch := peerRC(t, err)
		ticket, err := digest.Verify(tr, key, sum[:], *sig)
		if err != nil {
			t.Fatalf("VerifyDigestSignature after %#x: %v", mismatch, err)
		}
		t.Logf("key=%#x missing ticket=%#x changed digest=%#x hierarchy=%#x metadata=%#x HMAC=%d", alg, missing, mismatch, ticket.Hierarchy, ticket.Hash, len(ticket.HMAC))
		if missing != wantMissing || mismatch != wantMismatch || ticket.Hash != tpm2.TPMAlgSHA256 || ticket.Hierarchy != tpm2.TPMRHEndorsement || len(ticket.HMAC) != wantBytes {
			t.Fatal("digest peer behavior changed")
		}
		ps, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		err = ticket.Authorize(tr, ps, approved, ref, key.Name)
		if err != nil {
			t.Fatal("PolicyAuthorize", err)
		}
		got, err := (tpm2.PolicyGetDigest{PolicySession: ps}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		first := policyStateHash(approved, policyCCBytes(tpm2.TPMCCPolicyAuthorize), key.Name.Buffer)
		expected := policyStateHash(first[:], ref)
		if !bytes.Equal(got.PolicyDigest.Buffer, expected[:]) {
			t.Fatal("wrong policy digest")
		}
	}
}
