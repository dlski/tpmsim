// Both low-range EK algorithms traced end to end over Transport: certificate
// bytes read from NV in chunks, the EK primary's public area, and credential
// activation by a restricted signing AK.
package conformance_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	legacy "github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/legacy/tpm2/credactivation"
	"github.com/google/go-tpm/tpm2"
)

// TestEKEnrollmentBothEKs covers the enrolment path for both EKs with a pinned
// clock and seed. Round-trip agreement (MakeCredential + this TPM's
// ActivateCredential) is labelled separately from the independent legacy
// generator.
func TestEKEnrollmentBothEKs(t *testing.T) {
	now := time.Date(2031, 1, 2, 3, 4, 5, 0, time.UTC)
	s := newTPM(t,
		tpmsim.WithClock(func() time.Time { return now }),
		tpmsim.WithSeed([]byte("p01-enrollment-seed")))
	tr := s.Transport()
	secret := []byte("a 32-byte credential value here")

	type ekCase struct {
		alg  tpmsim.EKAlg
		tmpl tpm2.TPMTPublic
		nv   tpm2.TPMHandle
	}
	cases := []ekCase{
		{tpmsim.EKRSA2048, tpm2.RSAEKTemplate, 0x01C00002},
		{tpmsim.EKECCP256, tpm2.ECCEKTemplate, 0x01C0000A},
	}

	// Both EKs plus one AK is exactly the default transient budget.
	loaded := make([]*tpm2.CreatePrimaryResponse, len(cases))
	pubs := make([]*tpm2.TPMTPublic, len(cases))
	for i, tc := range cases {
		loaded[i] = createPrimary(t, tr, tpm2.TPMRHEndorsement, tc.tmpl)
		pub, err := loaded[i].OutPublic.Contents()
		if err != nil {
			t.Fatalf("%s: OutPublic: %v", tc.alg, err)
		}
		pubs[i] = pub
	}
	ak := createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	akPub, err := ak.OutPublic.Contents()
	if err != nil {
		t.Fatalf("AK OutPublic: %v", err)
	}
	wantAKName, err := tpm2.ObjectName(akPub)
	if err != nil {
		t.Fatalf("AK ObjectName: %v", err)
	}
	if !bytes.Equal(ak.Name.Buffer, wantAKName.Buffer) {
		t.Fatalf("AK name is not nameAlg||H(TPMT_PUBLIC)")
	}
	akName := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}

	for i, tc := range cases {
		// Read the manufactured certificate from NV over Transport in
		// 512-byte chunks.
		nrp, err := (tpm2.NVReadPublic{NVIndex: tc.nv}).Execute(tr)
		if err != nil {
			t.Fatalf("%s: NV_ReadPublic: %v", tc.alg, err)
		}
		np, err := nrp.NVPublic.Contents()
		if err != nil {
			t.Fatalf("%s: NVPublic: %v", tc.alg, err)
		}
		named := tpm2.NamedHandle{Handle: tc.nv, Name: nrp.NVName}
		var certDER []byte
		chunks := 0
		for off := 0; off < int(np.DataSize); {
			n := int(np.DataSize) - off
			if n > 512 {
				n = 512
			}
			r, err := (tpm2.NVRead{
				AuthHandle: tpm2.TPMRHOwner,
				NVIndex:    named,
				Size:       uint16(n),
				Offset:     uint16(off),
			}).Execute(tr)
			if err != nil {
				t.Fatalf("%s: NV_Read at %d: %v", tc.alg, off, err)
			}
			if len(r.Data.Buffer) != n {
				t.Fatalf("%s: NV_Read at %d returned %d bytes, want %d", tc.alg, off, len(r.Data.Buffer), n)
			}
			certDER = append(certDER, r.Data.Buffer...)
			off += n
			chunks++
		}
		t.Logf("%s: certificate %d bytes in %d chunks", tc.alg, len(certDER), chunks)
		if chunks < 2 {
			t.Fatalf("%s: certificate read took %d chunk(s); the chunked path was not exercised", tc.alg, chunks)
		}
		if !bytes.Equal(certDER, s.EKCertificate(tc.alg)) {
			// Simulator-only round trip: the accessor and the NV wire bytes.
			t.Fatalf("%s: NV certificate differs from EKCertificate", tc.alg)
		}
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			t.Fatalf("%s: parsing certificate: %v", tc.alg, err)
		}

		// Compare the certificate's key with the primary's public area and
		// with EKPublic, through independent decoders (x509 and go-tpm).
		ek := loaded[i]
		ekPub := pubs[i]
		key, err := tpm2.Pub(*ekPub)
		if err != nil {
			t.Fatalf("%s: tpm2.Pub: %v", tc.alg, err)
		}
		if !publicEqual(cert.PublicKey, key) {
			t.Fatalf("%s: certificate key differs from CreatePrimary public key", tc.alg)
		}
		if !publicEqual(s.EKPublic(tc.alg), key) {
			t.Fatalf("%s: EKPublic differs from CreatePrimary public key", tc.alg)
		}
		// The wire public area itself carries the certified key material.
		switch tc.alg {
		case tpmsim.EKRSA2048:
			u, err := ekPub.Unique.RSA()
			if err != nil {
				t.Fatalf("%s: Unique.RSA: %v", tc.alg, err)
			}
			if !bytes.Equal(u.Buffer, cert.PublicKey.(*rsa.PublicKey).N.Bytes()) {
				t.Fatalf("%s: public area modulus differs from the certificate", tc.alg)
			}
		case tpmsim.EKECCP256:
			u, err := ekPub.Unique.ECC()
			if err != nil {
				t.Fatalf("%s: Unique.ECC: %v", tc.alg, err)
			}
			cp := cert.PublicKey.(*ecdsa.PublicKey)
			point, err := cp.Bytes()
			if err != nil {
				t.Fatalf("%s: certificate public key: %v", tc.alg, err)
			}
			want := make([]byte, 1+len(u.X.Buffer)+len(u.Y.Buffer))
			want[0] = 4
			copy(want[1:], u.X.Buffer)
			copy(want[1+len(u.X.Buffer):], u.Y.Buffer)
			if !bytes.Equal(point, want) {
				t.Fatalf("%s: public area point differs from the certificate", tc.alg)
			}
		}
		wantName, err := tpm2.ObjectName(ekPub)
		if err != nil {
			t.Fatalf("%s: ObjectName: %v", tc.alg, err)
		}
		if !bytes.Equal(ek.Name.Buffer, wantName.Buffer) {
			t.Fatalf("%s: EK name is not nameAlg||H(TPMT_PUBLIC)", tc.alg)
		}

		// Activate a credential for the certified EK, authorized by the AK's
		// password and a PolicySecret session on the endorsement hierarchy.
		// This is a round trip within one implementation up to MakeCredential.
		idObj, enc, err := tpmsim.MakeCredential(ekPub, ak.Name, secret, nil)
		if err != nil {
			t.Fatalf("%s: MakeCredential: %v", tc.alg, err)
		}
		if got := activate(t, tr, akName, ek, idObj, enc); !bytes.Equal(got, secret) {
			t.Fatalf("%s: MakeCredential round trip recovered %q", tc.alg, got)
		}

		// The independent legacy generator must also activate the same EK.
		hv := &legacy.HashValue{Alg: legacy.AlgSHA256, Value: ak.Name.Buffer[2:]}
		legacyID, legacySecret, err := credactivation.Generate(hv, key, 16, secret)
		if err != nil {
			t.Fatalf("%s: credactivation.Generate: %v", tc.alg, err)
		}
		if got := activate(t, tr, akName, ek, legacyID[2:], legacySecret[2:]); !bytes.Equal(got, secret) {
			t.Fatalf("%s: legacy generator activation recovered %q", tc.alg, got)
		}

		// A blob encrypted to the other EK must not activate against this one.
		other := (i + 1) % len(cases)
		otherID, otherEnc, err := tpmsim.MakeCredential(pubs[other], ak.Name, secret, nil)
		if err != nil {
			t.Fatalf("%s: MakeCredential(other EK): %v", tc.alg, err)
		}
		if _, err := activateErr(tr, akName, ek, otherID, otherEnc); err == nil {
			t.Fatalf("%s: a credential made for the other EK was accepted", tc.alg)
		}
	}
}
