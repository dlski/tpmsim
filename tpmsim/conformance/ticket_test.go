package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/dlski/tpmsim/tpmsim/internal/client"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func setOwnerEnabled(t *testing.T, tr transport.TPM, on bool) {
	t.Helper()
	params := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner))
	enabled := byte(0)
	if on {
		enabled = 1
	}
	_, err := client.Single(tr, tpm2.TPMCCHierarchyControl, tpm2.NamedHandle{Handle: tpm2.TPMRHPlatform}, tpm2.PasswordAuth(nil), append(params, enabled))
	if err != nil {
		t.Fatal("HierarchyControl", err)
	}
}

func TestHashCheckTicketUse(t *testing.T) {
	tr := digestTransport(t, tpmsim.NewBuilder())
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	// Hold the signer constant while changing only the ticket issuer.
	check := func(sum tpm2.TPM2BDigest, ticket tpm2.TPMTTKHashCheck, accept bool) {
		t.Helper()
		_, legacy := (tpm2.Sign{KeyHandle: key, Digest: sum, Validation: ticket}).Execute(tr)
		_, fixed := digest.Sign(tr, key, nil, sum.Buffer, &ticket)
		if !accept {
			extRequireParam(t, legacy, tpm2.TPMRCTicket, 3)
			extRequireParam(t, fixed, tpm2.TPMRCTicket, 3)
		} else if legacy != nil || fixed != nil {
			t.Fatalf("Sign: %v, SignDigest: %v", legacy, fixed)
		}
	}
	for _, tc := range []struct {
		name        string
		first, last []byte
		safe        bool
	}{
		{"ordinary", []byte("data"), []byte(" ends"), true},
		{"generated", []byte{0xff, 0x54, 0x43, 0x47}, []byte("ends"), false},
		{"split prefix", []byte{0xff}, []byte{0x54, 0x43, 0x47, 1}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			message := append(bytes.Clone(tc.first), tc.last...)
			h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: message}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			start, err := (tpm2.HashSequenceStart{HashAlg: tpm2.TPMAlgSHA256}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			seq := sequenceTestAuth(start.SequenceHandle, nil)
			if _, err := (tpm2.SequenceUpdate{SequenceHandle: seq, Buffer: tpm2.TPM2BMaxBuffer{Buffer: tc.first}}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			done, err := (tpm2.SequenceComplete{SequenceHandle: seq, Buffer: tpm2.TPM2BMaxBuffer{Buffer: tc.last}, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(message)
			if !bytes.Equal(h.OutHash.Buffer, sum[:]) || !bytes.Equal(done.Result.Buffer, sum[:]) || !bytes.Equal(tpm2.Marshal(h.Validation), tpm2.Marshal(done.Validation)) {
				t.Fatal("one-shot and split hash results disagree")
			}
			check(h.OutHash, h.Validation, tc.safe)
			if tc.safe {
				bad := h.Validation
				bad.Hierarchy = tpm2.TPMRHLockout
				_, err := (tpm2.Sign{KeyHandle: key, Digest: h.OutHash, Validation: bad}).Execute(tr)
				extRequireParam(t, err, tpm2.TPMRCValue, 3)
				_, err = digest.Sign(tr, key, nil, h.OutHash.Buffer, &bad)
				extRequireParam(t, err, tpm2.TPMRCValue, 3)
				setOwnerEnabled(t, tr, false)
				check(done.Result, done.Validation, false)
				setOwnerEnabled(t, tr, true)
				check(done.Result, done.Validation, true)
			}
		})
	}
}

func TestSigningParameterOrder(t *testing.T) {
	tr := openBasicPlatform(t).Transport()
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("data")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	sign := tpm2.Sign{KeyHandle: key, Validation: h.Validation}
	sign.Digest.Buffer = make([]byte, 65)
	sign.Validation.Digest.Buffer = make([]byte, 65)
	_, err = sign.Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCSize, 1)
	sign.Digest = h.OutHash
	_, err = sign.Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCSize, 3)
	sign.Validation = h.Validation
	if _, err := sign.Execute(tr); err != nil {
		t.Fatal("retry with original ticket", err)
	}

	quote := tpm2.Quote{SignHandle: key, QualifyingData: tpm2.TPM2BData{Buffer: make([]byte, 67)}}
	_, err = quote.Execute(tr)
	extRequireParam(t, err, tpm2.TPMRCSize, 1)
	quote.QualifyingData.Buffer = quote.QualifyingData.Buffer[:66]
	if _, err := quote.Execute(tr); err != nil {
		t.Fatal("retry at qualifying data limit", err)
	}
}

func TestHashParameterOrder(t *testing.T) {
	for _, tr := range []transport.TPM{newTPM(t).Transport(), openBasicPlatform(t).Transport()} {
		h := tpm2.Hash{HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHLockout}
		h.Data.Buffer = make([]byte, 1025)
		_, err := h.Execute(tr)
		extRequireParam(t, err, tpm2.TPMRCSize, 1)
		h.Data.Buffer = h.Data.Buffer[:1024]
		for _, hier := range []tpm2.TPMHandle{tpm2.TPMRHLockout, tpm2.TPMRHFWOwner, 0x40010000} {
			h.Hierarchy = hier
			_, err = h.Execute(tr)
			extRequireParam(t, err, tpm2.TPMRCValue, 3)
		}
		h.Hierarchy = tpm2.TPMRHOwner
		if _, err := h.Execute(tr); err != nil {
			t.Fatal("retry at advertised limit", err)
		}
	}
}

func TestDigestTicketLifetime(t *testing.T) {
	d, err := tpmsim.NewBuilder().WithDigestCommands().Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	primary := func(tr transport.TPM) tpm2.NamedHandle {
		t.Helper()
		ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
		return tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	}
	approved := make([]byte, 32)
	issue := func(tr transport.TPM, key tpm2.NamedHandle) (*tpm2.HashResponse, digest.Ticket) {
		t.Helper()
		h, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: approved}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := digest.Sign(tr, key, nil, h.OutHash.Buffer, &h.Validation)
		if err != nil {
			t.Fatal(err)
		}
		ticket, err := digest.Verify(tr, key, h.OutHash.Buffer, *sig)
		if err != nil {
			t.Fatal(err)
		}
		return h, ticket
	}
	original := primary(d.Transport())
	h, ticket := issue(d.Transport(), original)
	saved, err := d.State()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := tpmsim.NewBuilder().WithDigestCommands().With(tpmsim.WithState(saved)).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	tr := restored.Transport()
	name := original.Name
	key := primary(tr)
	if !bytes.Equal(key.Name.Buffer, name.Buffer) {
		t.Fatal("endorsement signer changed on restore")
	}
	if _, err := digest.Sign(tr, key, nil, h.OutHash.Buffer, &h.Validation); err != nil {
		t.Fatal("restored owner ticket", err)
	}
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	if err := ticket.Authorize(tr, ps, approved, nil, name); err != nil {
		t.Fatal("restored endorsement ticket", err)
	}

	// Clear preserves the endorsement primary identity but rotates both proofs.
	if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHLockout}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	key = primary(tr)
	if !bytes.Equal(key.Name.Buffer, name.Buffer) {
		t.Fatal("endorsement signer changed on Clear")
	}
	_, err = digest.Sign(tr, key, nil, h.OutHash.Buffer, &h.Validation)
	extRequireParam(t, err, tpm2.TPMRCTicket, 3)
	ps = startPolicySession(t, tr, tpm2.TPMSEPolicy)
	if err := ticket.Authorize(tr, ps, approved, nil, name); err != tpm2.TPMRCPolicy || !bytes.Equal(policyDigest(t, tr, ps), approved) {
		t.Fatalf("old approval after Clear: %v", err)
	}
	_, fresh := issue(tr, key)
	if err := fresh.Authorize(tr, ps, approved, nil, name); err != nil || !bytes.Equal(policyDigest(t, tr, ps), extAuthorizerDigest(name.Buffer, nil)) {
		t.Fatalf("new approval after Clear: %v", err)
	}
}

// Two devices with one seed and entropy source derive the same NULL primary.
// Their proofs always use fresh randomness, so a genuine NULL ticket is good only on the device that issued it
// and only until reset (Part 1 §11.5).
func TestNullHierarchyTicketIssuer(t *testing.T) {
	open := func() *tpmsim.TPM {
		return openBasicPlatform(t, tpmsim.WithSeed([]byte("null tickets")), tpmsim.WithRand(newFixedRand()),
			tpmsim.WithClock(func() time.Time { return time.Unix(1800000000, 0) }))
	}
	first, second := open(), open()
	certify := func(tr transport.TPM, made, evidence *tpm2.CreatePrimaryResponse) error {
		key := tpm2.NamedHandle{Handle: made.ObjectHandle, Name: made.Name}
		_, err := (tpm2.CertifyCreation{SignHandle: key, ObjectHandle: key, CreationHash: evidence.CreationHash,
			InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull}, CreationTicket: evidence.CreationTicket}).Execute(tr)
		return err
	}
	a := createPrimary(t, first.Transport(), tpm2.TPMRHNull, akTemplate(tpm2.TPMAlgECC))
	b := createPrimary(t, second.Transport(), tpm2.TPMRHNull, akTemplate(tpm2.TPMAlgECC))
	if !bytes.Equal(a.Name.Buffer, b.Name.Buffer) || !bytes.Equal(a.CreationHash.Buffer, b.CreationHash.Buffer) {
		t.Fatal("devices must differ only in their proofs")
	}
	if err := certify(first.Transport(), a, a); err != nil {
		t.Fatal("issuing device", err)
	}
	extRequireParam(t, certify(second.Transport(), b, a), tpm2.TPMRCTicket, 4)
	if err := certify(second.Transport(), b, b); err != nil {
		t.Fatal("retry with its own ticket", err)
	}

	// A platform Restart keeps the NULL seed, so the proof must survive too.
	if err := first.Restart(); err != nil {
		t.Fatal(err)
	}
	again := createPrimary(t, first.Transport(), tpm2.TPMRHNull, akTemplate(tpm2.TPMAlgECC))
	if err := certify(first.Transport(), again, a); err != nil {
		t.Fatal("ticket from before Restart", err)
	}

	// PolicySigned and PolicyTicket share the proof.
	priv := extGenECC(t)
	pub := extECCPublic(&priv.PublicKey, tpm2.TPMAlgECDSA, extSignAttrs())
	tr := second.Transport()
	key := extLoadPublic(t, tr, pub, tpm2.TPMRHNull)
	ps, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
	signed, err := signedPolicySignedCall(t, tr, key, ps, nil, nil, nil, -60,
		extSign(t, priv, tpm2.TPMAlgECDSA, signedAuthHashOf(nil, nil, nil, -60)))
	if err != nil {
		t.Fatal(err)
	}
	redeem := func(tr transport.TPM) (tpm2.TPMHandle, uint32) {
		t.Helper()
		ps, _ := signedStartSession(t, tr, tpm2.TPMSEPolicy)
		return ps, signedTicketRC(t, tr, ps, signed.Timeout.Buffer, nil, nil, key.Name.Buffer,
			signed.PolicyTicket.Tag, signed.PolicyTicket.Hierarchy, signed.PolicyTicket.Digest.Buffer)
	}
	if signed.PolicyTicket.Hierarchy != tpm2.TPMRHNull {
		t.Fatalf("ticket hierarchy %#x", signed.PolicyTicket.Hierarchy)
	}
	if _, rc := redeem(tr); rc != 0 {
		t.Fatalf("issuing device rc=%#x", rc)
	}
	ps, rc := redeem(first.Transport())
	if rc != extParamRC(tpm2.TPMRCTicket, 5) || !bytes.Equal(policyDigest(t, first.Transport(), ps), make([]byte, 32)) {
		t.Fatalf("other device rc=%#x", rc)
	}
}
