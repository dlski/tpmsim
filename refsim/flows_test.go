// Each engine signs and activates with its own keys. Check the same outcomes
// without expecting identical credentials, tickets or signatures.
package refsim

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"example.org/tpmsim"
	legacy "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/legacy/tpm2/credactivation"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// check is one typed observation. verified, when non-nil, must be true: a
// signature that does not verify is a failure, not a difference of opinion.
type check struct {
	name     string
	err      error
	verified *bool
	wantErr  error
}

// akTemplate is a restricted signing key. The reference requires an explicit
// signing scheme for a restricted signing key, so the template names one.
func akTemplate(alg tpm2.TPMAlgID) tpm2.TPMTPublic {
	attrs := tpm2.TPMAObject{
		FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
		UserWithAuth: true, Restricted: true, SignEncrypt: true,
	}
	switch alg {
	case tpm2.TPMAlgRSA:
		return tpm2.TPMTPublic{
			Type: tpm2.TPMAlgRSA, NameAlg: tpm2.TPMAlgSHA256, ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, &tpm2.TPMSRSAParms{
				KeyBits: 2048,
				Scheme: tpm2.TPMTRSAScheme{
					Scheme:  tpm2.TPMAlgRSASSA,
					Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgRSASSA, &tpm2.TPMSSigSchemeRSASSA{HashAlg: tpm2.TPMAlgSHA256}),
				},
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgRSA, &tpm2.TPM2BPublicKeyRSA{Buffer: make([]byte, 256)}),
		}
	default:
		return tpm2.TPMTPublic{
			Type: tpm2.TPMAlgECC, NameAlg: tpm2.TPMAlgSHA256, ObjectAttributes: attrs,
			Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
				CurveID: tpm2.TPMECCNistP256,
				Scheme: tpm2.TPMTECCScheme{
					Scheme:  tpm2.TPMAlgECDSA,
					Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
				},
			}),
			Unique: tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{
				X: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
				Y: tpm2.TPM2BECCParameter{Buffer: make([]byte, 32)},
			}),
		}
	}
}

func boolp(v bool) *bool { return &v }

// scenario runs the signing, attestation and activation flows and returns one
// typed check per observation.
func scenario(tp transport.TPM) []check {
	var out []check
	add := func(name string, err error, verified *bool, want error) {
		out = append(out, check{name: name, err: err, verified: verified, wantErr: want})
	}

	ak, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(akTemplate(tpm2.TPMAlgECC)),
	}).Execute(tp)
	if err != nil {
		add("create-ak", err, nil, nil)
		return out
	}
	add("create-ak", nil, nil, nil)
	named := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	akPub, err := tpm2.Pub(*mustContents(ak))
	if err != nil {
		add("ak-public", err, nil, nil)
		return out
	}

	// Hash then Sign: the ticket certifies the digest, so this must succeed and
	// the signature must verify.
	h, err := (tpm2.Hash{
		Data: tpm2.TPM2BMaxBuffer{Buffer: []byte("abc")}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner,
	}).Execute(tp)
	add("hash", err, nil, nil)
	if err == nil {
		sig, serr := (tpm2.Sign{
			KeyHandle: named, Digest: tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer}, Validation: h.Validation,
		}).Execute(tp)
		add("sign-digest", serr, nil, nil)
		if serr == nil {
			es, _ := sig.Signature.Signature.ECDSA()
			sum := sha256.Sum256([]byte("abc"))
			ok := ecdsa.Verify(akPub.(*ecdsa.PublicKey), sum[:],
				new(big.Int).SetBytes(es.SignatureR.Buffer), new(big.Int).SetBytes(es.SignatureS.Buffer))
			add("sign-digest-verifies", nil, boolp(ok), nil)
		}
		// The ticket does not certify the message the digest came from.
		_, serr = (tpm2.Sign{
			KeyHandle: named, Digest: tpm2.TPM2BDigest{Buffer: []byte("abc")}, Validation: h.Validation,
		}).Execute(tp)
		add("sign-message-refused", serr, boolp(protectedPolicyLockoutRC(serr) == uint32(tpm2.TPMRCTicket)|0x340), tpm2.TPMRCTicket)
	}

	// Quote: the signature is over one hash of the attestation, and it must
	// verify.
	q, err := (tpm2.Quote{
		SignHandle:     named,
		QualifyingData: tpm2.TPM2BData{Buffer: []byte("qd")},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
		}},
	}).Execute(tp)
	add("quote", err, nil, nil)
	if err == nil {
		attest := tpm2.Marshal(q.Quoted)[2:]
		sum := sha256.Sum256(attest)
		es, _ := q.Signature.Signature.ECDSA()
		ok := ecdsa.Verify(akPub.(*ecdsa.PublicKey), sum[:],
			new(big.Int).SetBytes(es.SignatureR.Buffer), new(big.Int).SetBytes(es.SignatureS.Buffer))
		add("quote-verifies", nil, boolp(ok), nil)
	}

	// Certify with an RSA key, verified with crypto/rsa.
	rak, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(akTemplate(tpm2.TPMAlgRSA)),
	}).Execute(tp)
	add("create-rsa-ak", err, nil, nil)
	if err == nil {
		rn := tpm2.NamedHandle{Handle: rak.ObjectHandle, Name: rak.Name}
		c, cerr := (tpm2.Certify{
			ObjectHandle: rn, SignHandle: rn, InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		}).Execute(tp)
		add("certify", cerr, nil, nil)
		if cerr == nil {
			attest := tpm2.Marshal(c.CertifyInfo)[2:]
			rs, _ := c.Signature.Signature.RSASSA()
			rpub, _ := tpm2.Pub(*mustContents(rak))
			sum := sha256.Sum256(attest)
			ok := rsa.VerifyPKCS1v15(rpub.(*rsa.PublicKey), crypto.SHA256, sum[:], rs.Sig.Buffer) == nil
			add("certify-verifies", nil, boolp(ok), nil)
		}
	}

	// ActivateCredential, with our MakeCredential and with the legacy generator.
	ek, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(tpm2.RSAEKTemplate),
	}).Execute(tp)
	add("create-ek", err, nil, nil)
	if err == nil {
		ekPub, _ := ek.OutPublic.Contents()
		secret := []byte("a 32 byte credential value 12345")
		idObj, encSecret, merr := tpmsim.MakeCredential(ekPub, ak.Name, secret, nil)
		add("make-credential", merr, nil, nil)
		if merr == nil {
			recovered, aerr := activate(tp, ak, ek, idObj, encSecret)
			add("activate-ours", aerr, boolp(bytes.Equal(recovered, secret)), nil)
		}
		hv := &legacy.HashValue{Alg: legacy.AlgSHA256, Value: ak.Name.Buffer[2:]}
		ekRSA, _ := tpm2.Pub(*ekPub)
		id2, enc2, gerr := credactivation.Generate(hv, ekRSA, 16, secret)
		add("legacy-generate", gerr, nil, nil)
		if gerr == nil {
			// The legacy generator returns the buffers with their 2-byte size
			// prefixes.
			recovered, aerr := activate(tp, ak, ek, id2[2:], enc2[2:])
			add("activate-legacy", aerr, boolp(bytes.Equal(recovered, secret)), nil)
		}
	}
	return out
}

// activate runs one policy-session activation.
func activate(tp transport.TPM, ak, ek *tpm2.CreatePrimaryResponse, idObject, encSecret []byte) ([]byte, error) {
	sess := tpm2.Policy(tpm2.TPMAlgSHA256, 32, func(t transport.TPM, handle tpm2.TPMISHPolicy, nonce tpm2.TPM2BNonce) error {
		_, err := (tpm2.PolicySecret{AuthHandle: tpm2.TPMRHEndorsement, PolicySession: handle, NonceTPM: nonce}).Execute(t)
		return err
	})
	r, err := (tpm2.ActivateCredential{
		ActivateHandle: tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name},
		KeyHandle:      tpm2.AuthHandle{Handle: ek.ObjectHandle, Name: ek.Name, Auth: sess},
		CredentialBlob: tpm2.TPM2BIDObject{Buffer: idObject},
		Secret:         tpm2.TPM2BEncryptedSecret{Buffer: encSecret},
	}).Execute(tp)
	if err != nil {
		return nil, err
	}
	return r.CertInfo.Buffer, nil
}

func mustContents(r *tpm2.CreatePrimaryResponse) *tpm2.TPMTPublic {
	p, err := r.OutPublic.Contents()
	if err != nil {
		panic(err)
	}
	return p
}

// diffChecks requires both runs to satisfy the same typed expectation and
// returns a description of every mismatch. A positive case must succeed on
// both; a refusal must carry the exact sentinel; every verification must be
// true, so two implementations agreeing on a wrong answer still fail.
func diffChecks(ref, sim []check) []string {
	var bad []string
	if len(ref) != len(sim) {
		return []string{fmt.Sprintf("the reference produced %d checks and tpmsim %d", len(ref), len(sim))}
	}
	for i := range ref {
		r, g := ref[i], sim[i]
		if r.name != g.name {
			bad = append(bad, fmt.Sprintf("check %d is %q against the reference and %q here", i, r.name, g.name))
			continue
		}
		for _, one := range []struct {
			who string
			c   check
		}{{"reference", r}, {"tpmsim", g}} {
			switch {
			case one.c.wantErr != nil:
				if !errors.Is(one.c.err, one.c.wantErr) {
					bad = append(bad, fmt.Sprintf("%s/%s: %v, want %v", one.who, one.c.name, one.c.err, one.c.wantErr))
				}
			default:
				if one.c.err != nil {
					bad = append(bad, fmt.Sprintf("%s/%s: unexpected error %v", one.who, one.c.name, one.c.err))
				}
			}
			if one.c.verified != nil && !*one.c.verified {
				bad = append(bad, fmt.Sprintf("%s/%s: result verification failed", one.who, one.c.name))
			}
		}
	}
	return bad
}

// TestFlowAgreement preserves the original enrollment comparison and
// exercises the platform profile and every enabled reference independently.
func TestFlowAgreement(t *testing.T) {
	s, err := tpmsim.Open(tpmsim.WithSeed([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	enrollment := scenario(s.Transport())
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			checks := scenario(stateEngine(t, engine))
			for _, c := range checks {
				t.Logf("%-24s err=%v verified=%v", c.name, c.err, fmtVerified(c.verified))
			}
			for _, msg := range diffChecks(checks, enrollment) {
				t.Error(msg)
			}
		})
	}
}

// TestDeviceMakeCredential exercises the Part 3 command separately from
// the two host generators in TestFlowAgreement. Enrollment omits this command.
func TestDeviceMakeCredential(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			create := func(pub tpm2.TPMTPublic) *tpm2.CreatePrimaryResponse {
				t.Helper()
				r, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHEndorsement, InPublic: tpm2.New2B(pub)}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				return r
			}
			ek := create(tpm2.RSAEKTemplate)
			ak := create(akTemplate(tpm2.TPMAlgECC))
			secret := bytes.Repeat([]byte{0x42}, 32)
			cmd := tpm2.MakeCredential{Handle: ek.ObjectHandle, ObjectName: ak.Name, Credential: tpm2.TPM2BDigest{Buffer: append(bytes.Clone(secret), 1)}}
			if _, err := cmd.Execute(tr); protectedPolicyLockoutRC(err) != 0x1d5 {
				t.Errorf("oversized credential: %v, want SIZE at parameter 1", err)
			}
			cmd.Credential.Buffer = secret
			r, err := cmd.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			got, err := activate(tr, ak, ek, r.CredentialBlob.Buffer, r.Secret.Buffer)
			if err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("credential did not round trip: %v", err)
			}
		})
	}
}

func fmtVerified(v *bool) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprint(*v)
}

// TestDiffChecksDiscriminates proves the flow comparison fails when it should,
// including when both implementations agree on a bad result.
func TestDiffChecksDiscriminates(t *testing.T) {
	good := check{name: "ok", verified: boolp(true)}
	if got := diffChecks([]check{good}, []check{good}); len(got) != 0 {
		t.Errorf("two good runs were reported as a mismatch: %v", got)
	}
	// A false verification on either side must be reported.
	if got := diffChecks([]check{good}, []check{{name: "ok", verified: boolp(false)}}); len(got) == 0 {
		t.Error("a signature that did not verify was accepted")
	}
	if got := diffChecks([]check{{name: "ok", verified: boolp(false)}}, []check{{name: "ok", verified: boolp(false)}}); len(got) == 0 {
		t.Error("both implementations agreeing on a failed verification was accepted")
	}
	// A refusal must carry the precise sentinel, not merely some error.
	if got := diffChecks(
		[]check{{name: "r", err: tpm2.TPMRCTicket, wantErr: tpm2.TPMRCTicket}},
		[]check{{name: "r", err: tpm2.TPMRCValue, wantErr: tpm2.TPMRCTicket}}); len(got) == 0 {
		t.Error("the wrong sentinel was accepted")
	}
	if got := diffChecks(
		[]check{{name: "r", err: nil, wantErr: tpm2.TPMRCTicket}},
		[]check{{name: "r", err: tpm2.TPMRCTicket, wantErr: tpm2.TPMRCTicket}}); len(got) == 0 {
		t.Error("a missing refusal was accepted")
	}
	// A positive case that succeeds on both is fine; one that fails on either is
	// not.
	if got := diffChecks([]check{{name: "p"}}, []check{{name: "p", err: errors.New("boom")}}); len(got) == 0 {
		t.Error("an unexpected error was accepted")
	}
	if got := diffChecks([]check{{name: "p"}}, []check{{name: "q"}}); len(got) == 0 {
		t.Error("mismatched check names were accepted")
	}
}
