package conformance_test

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/digest"
	"github.com/dlski/tpmsim/tpmsim/internal/client"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func digestTransport(t *testing.T, b *tpmsim.Builder) transport.TPM {
	t.Helper()
	d, err := b.WithDigestCommands().Profile(tpmsim.DefaultProfile()).Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d.Transport()
}

func TestSignDigest(t *testing.T) {
	for _, alg := range []tpm2.TPMAlgID{tpm2.TPMAlgRSASSA, tpm2.TPMAlgRSAPSS, tpm2.TPMAlgECDSA} {
		t.Run(fmt.Sprintf("%#x", alg), func(t *testing.T) {
			tr := digestTransport(t, tpmsim.NewBuilder())
			tmpl := akTemplate(tpm2.TPMAlgRSA)
			switch alg {
			case tpm2.TPMAlgECDSA:
				tmpl = akTemplate(tpm2.TPMAlgECC)
			case tpm2.TPMAlgRSAPSS:
				p, err := tmpl.Parameters.RSADetail()
				if err != nil {
					t.Fatal(err)
				}
				p.Scheme = tpm2.TPMTRSAScheme{Scheme: alg, Details: tpm2.NewTPMUAsymScheme(alg, &tpm2.TPMSSigSchemeRSAPSS{HashAlg: tpm2.TPMAlgSHA256})}
				tmpl.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgRSA, p)
			}
			primary := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
			key := tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}
			message := []byte("signed by restricted key")
			hashed, err := (tpm2.Hash{Data: tpm2.TPM2BMaxBuffer{Buffer: message}, HashAlg: tpm2.TPMAlgSHA256, Hierarchy: tpm2.TPMRHOwner}).Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(message)
			if !bytes.Equal(hashed.OutHash.Buffer, sum[:]) {
				t.Fatal("unexpected hash")
			}
			_, err = digest.Sign(tr, key, nil, sum[:], nil)
			extRequireParam(t, err, tpm2.TPMRCTicket, 3)
			_, err = digest.Sign(tr, key, nil, sum[:31], &hashed.Validation)
			extRequireParam(t, err, tpm2.TPMRCSize, 2)
			changed := sum
			changed[0] ^= 1
			_, err = digest.Sign(tr, key, nil, changed[:], &hashed.Validation)
			extRequireParam(t, err, tpm2.TPMRCTicket, 3)
			wrong := hashed.Validation
			wrong.Tag = tpm2.TPMSTVerified
			_, err = digest.Sign(tr, key, nil, sum[:], &wrong)
			extRequireParam(t, err, tpm2.TPMRCTag, 3)
			wrong = hashed.Validation
			wrong.Hierarchy = tpm2.TPMRHNull
			_, err = digest.Sign(tr, key, nil, sum[:], &wrong)
			extRequireParam(t, err, tpm2.TPMRCTicket, 3)
			sig, err := digest.Sign(tr, key, tpm2.HMAC(tpm2.TPMAlgSHA256, 16), sum[:], &hashed.Validation)
			if err != nil {
				t.Fatal(err)
			}
			if sig.SigAlg != alg {
				t.Fatal("wrong fixed scheme")
			}
			if alg == tpm2.TPMAlgRSAPSS {
				pub, err := tpm2.Pub(*mustContents(primary))
				if err != nil {
					t.Fatal(err)
				}
				pss, err := sig.Signature.RSAPSS()
				if err != nil {
					t.Fatal(err)
				}
				if err := rsa.VerifyPSS(pub.(*rsa.PublicKey), crypto.SHA256, sum[:], pss.Sig.Buffer, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}); err != nil {
					t.Fatal(err)
				}
			} else if err := verifySignature(nil, nil, primary, tmpl.Type, sum[:], *sig); err != nil {
				t.Fatal(err)
			}
			_, err = digest.Verify(tr, key, changed[:], *sig)
			extRequireParam(t, err, tpm2.TPMRCSignature, 3)
			_, err = digest.Verify(tr, key, sum[:31], *sig)
			extRequireParam(t, err, tpm2.TPMRCSize, 2)
			ticket, err := digest.Verify(tr, key, sum[:], *sig)
			if err != nil || ticket.Hash != tpm2.TPMAlgSHA256 || ticket.Hierarchy != tpm2.TPMRHOwner || len(ticket.HMAC) != 64 {
				t.Fatalf("ticket after refusals: %v", err)
			}
		})
	}
}

func TestDigestPolicyAuthorize(t *testing.T) {
	tr := digestTransport(t, tpmsim.NewBuilder())
	tmpl := akTemplate(tpm2.TPMAlgECC)
	tmpl.ObjectAttributes.Restricted = false
	p, err := tmpl.Parameters.ECCDetail()
	if err != nil {
		t.Fatal(err)
	}
	p.Scheme.Details = tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA384})
	tmpl.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, p)
	primary := createPrimary(t, tr, tpm2.TPMRHOwner, tmpl)
	key := tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	approved := policyDigest(t, tr, ps)
	ref := []byte("release")
	sum := sha512.Sum384(append(bytes.Clone(approved), ref...))
	sig, err := digest.Sign(tr, key, nil, sum[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	ecc, err := sig.Signature.ECDSA()
	if err != nil {
		t.Fatal(err)
	}
	ecc.Hash = tpm2.TPMAlgSHA256
	_, err = digest.Verify(tr, key, sum[:], *sig)
	extRequireParam(t, err, tpm2.TPMRCScheme, 3)
	ecc.Hash = tpm2.TPMAlgSHA384
	ticket, err := digest.Verify(tr, key, sum[:], *sig)
	if err != nil || ticket.Hash != tpm2.TPMAlgSHA384 {
		t.Fatalf("ticket must identify SHA-384: %v", err)
	}
	for _, bad := range []digest.Ticket{
		{Hash: tpm2.TPMAlgSHA256, Hierarchy: ticket.Hierarchy, HMAC: ticket.HMAC},
		{Hash: ticket.Hash, Hierarchy: tpm2.TPMRHNull},
		{Hash: ticket.Hash, Hierarchy: tpm2.TPMRHEndorsement, HMAC: ticket.HMAC},
	} {
		if err := bad.Authorize(tr, ps, approved, ref, key.Name); err != tpm2.TPMRCPolicy {
			t.Fatalf("invalid digest ticket: %v", err)
		}
	}
	if err := ticket.Authorize(tr, ps, approved, []byte("changed"), key.Name); err != tpm2.TPMRCPolicy {
		t.Fatalf("changed ref: %v", err)
	}
	setOwnerEnabled(t, tr, false)
	if err := ticket.Authorize(tr, ps, approved, ref, key.Name); err != tpm2.TPMRCPolicy {
		t.Fatalf("disabled ticket issuer: %v", err)
	}
	setOwnerEnabled(t, tr, true)
	if !bytes.Equal(policyDigest(t, tr, ps), approved) {
		t.Fatal("invalid ticket changed policy")
	}
	if err := ticket.Authorize(tr, ps, approved, ref, key.Name); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(policyDigest(t, tr, ps), extAuthorizerDigest(key.Name.Buffer, ref)) {
		t.Fatal("wrong authorized policy")
	}
}

func TestDigestKeyBoundaries(t *testing.T) {
	tr := digestTransport(t, tpmsim.NewBuilder().WithMLDSA())
	priv := extGenECC(t)
	sum := sha256.Sum256([]byte("external"))
	sig := extSign(t, priv, tpm2.TPMAlgECDSA, sum[:])
	load := func(scheme tpm2.TPMAlgID) tpm2.NamedHandle {
		pub := extECCPublic(&priv.PublicKey, scheme, extSignAttrs())
		obj := extLoadPublic(t, tr, pub, tpm2.TPMRHNull)
		return tpm2.NamedHandle{Handle: obj.ObjectHandle, Name: obj.Name}
	}
	key := load(tpm2.TPMAlgECDSA)
	_, err := digest.Sign(tr, key, nil, sum[:], nil)
	if !errors.Is(err, tpm2.TPMRCAuthUnavailable) {
		t.Fatalf("public-only SignDigest: %v", err)
	}
	_, err = client.Single(tr, digest.CCVerifyDigestSignature, key, nil, []byte{0, 1, 1})
	extRequireParam(t, err, tpm2.TPMRCSize, 1)
	wrong := extSign(t, extGenRSA(t), tpm2.TPMAlgRSASSA, sum[:])
	_, err = digest.Verify(tr, key, sum[:], wrong)
	extRequireParam(t, err, tpm2.TPMRCScheme, 3)
	ticket, err := digest.Verify(tr, key, sum[:], sig)
	if err != nil || ticket.Hierarchy != tpm2.TPMRHNull || ticket.Hash != 0 || len(ticket.HMAC) != 0 {
		t.Fatalf("NULL ticket: %v", err)
	}
	ps := startPolicySession(t, tr, tpm2.TPMSEPolicy)
	approved := policyDigest(t, tr, ps)
	trial := startPolicySession(t, tr, tpm2.TPMSETrial)
	// PolicyAuthorize parses the ticket even in a trial. A short NULL has
	// no metadata. Its last two bytes encode an empty HMAC.
	short := extPolicyAuthorizeParams(approved, nil, key.Name.Buffer, digest.STDigestVerified, tpm2.TPMRHNull, nil)
	missing := extPolicyAuthorizeParams(approved, nil, key.Name.Buffer, digest.STDigestVerified, tpm2.TPMRHOwner, nil)
	for _, params := range [][]byte{append(bytes.Clone(short), 0), append(bytes.Clone(short), 0, 0), missing} {
		if rc := rawPolicyRC(t, tr, tpm2.TPMCCPolicyAuthorize, trial, params); rc != extParamRC(tpm2.TPMRCHash, 4) {
			t.Fatalf("bad digest metadata: %#x", rc)
		}
		if !bytes.Equal(policyDigest(t, tr, trial), approved) {
			t.Fatal("malformed ticket changed trial policy")
		}
	}
	for _, form := range []digest.Ticket{ticket, {Hierarchy: tpm2.TPMRHNull, Hash: tpm2.TPMAlgSHA256}} {
		if err := form.Authorize(tr, ps, approved, nil, key.Name); err != tpm2.TPMRCPolicy || !bytes.Equal(approved, policyDigest(t, tr, ps)) {
			t.Fatalf("real session: %v", err)
		}
		if err := form.Authorize(tr, trial, approved, nil, key.Name); err != nil || !bytes.Equal(policyDigest(t, tr, trial), extAuthorizerDigest(key.Name.Buffer, nil)) {
			t.Fatalf("trial calculation: %v", err)
		}
	}
	_, err = digest.Verify(tr, load(tpm2.TPMAlgNull), sum[:], sig)
	extRequireHandle(t, err, tpm2.TPMRCScheme, 1)
	ak, pub := dsaPrimary(t, tr)
	_, err = digest.Sign(tr, ak, nil, sum[:], nil)
	extRequireHandle(t, err, tpm2.TPMRCAttributes, 1)
	_, err = digest.Verify(tr, ak, sum[:], sig)
	extRequireHandle(t, err, tpm2.TPMRCAttributes, 1)
	dsaQuote(t, tr, ak, pub, nil)
}

func TestDigestDisabled(t *testing.T) {
	tr := openBasicPlatform(t).Transport()
	for _, cc := range []tpm2.TPMCC{digest.CCVerifyDigestSignature, digest.CCSignDigest} {
		if rc := rawPolicyRC(t, tr, cc, 0x80000000, nil); rc != uint32(tpm2.TPMRCCommandCode) {
			t.Fatalf("disabled %#x: %#x", cc, rc)
		}
	}
}
