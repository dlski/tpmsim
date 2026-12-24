package refsim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Issue the extra-byte request first. Use only password or sessionless commands
// so a changed parameter area cannot invalidate an authorization HMAC.
type parameterEndTransport struct {
	transport.TPM
	t    *testing.T
	want tpm2.TPMRC
	seen map[tpm2.TPMCC]bool
}

func (p *parameterEndTransport) Send(cmd []byte) ([]byte, error) {
	p.t.Helper()
	cc := tpm2.TPMCC(binary.BigEndian.Uint32(cmd[6:]))
	long := append(bytes.Clone(cmd), 0)
	binary.BigEndian.PutUint32(long[2:], uint32(len(long)))
	rsp, err := p.TPM.Send(long)
	if err != nil {
		return nil, err
	}
	if len(rsp) < 10 || int(binary.BigEndian.Uint32(rsp[2:])) != len(rsp) {
		p.t.Fatalf("command %#x: invalid response length", uint32(cc))
	}
	rc := tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:]))
	if rc != p.want || (rc != 0 && len(rsp) != 10) {
		p.t.Fatalf("command %#x with trailing byte: rc=%#x (%d bytes), want %#x", uint32(cc), uint32(rc), len(rsp), uint32(p.want))
	}
	p.seen[cc] = true
	if rc == 0 {
		// The pinned fwTPM already executed this operation. Repeating it
		// would try to flush the same session or persist in an occupied slot.
		return rsp, nil
	}
	return p.TPM.Send(cmd)
}

func TestParameterEnd(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) { checkParameterEnd(t, stateEngine(t, engine), tpm2.TPMRCSize) })
	}
}

func TestFWTPMParameterEnd(t *testing.T) {
	bin := os.Getenv("TPMSIM_FWTPM")
	if bin == "" {
		t.Skip("set TPMSIM_FWTPM to the pinned fwTPM server")
	}
	checkParameterEnd(t, startFWTPM(t, bin), tpm2.TPMRCSuccess)
}

func checkParameterEnd(t *testing.T, tr transport.TPM, want tpm2.TPMRC) {
	t.Helper()
	p := &parameterEndTransport{TPM: tr, t: t, want: want, seen: make(map[tpm2.TPMCC]bool)}
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := (tpm2.GetCapability{Capability: tpm2.TPMCapTPMProperties, Property: 0x100, PropertyCount: 1}).Execute(p)
	check(err)

	// Use a real approval so the retry has an observable policy update.
	ps, _ := signedStartSession(t, p, tpm2.TPMSEPolicy)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	authority, err := (tpm2.LoadExternal{Hierarchy: tpm2.TPMRHOwner, InPublic: tpm2.New2B(signedECCPublic(t, &signer.PublicKey))}).Execute(p)
	check(err)
	approved := readPolicyStateDigest(t, tr, ps)
	sum := sha256.Sum256(approved[:])
	ticket, err := (tpm2.VerifySignature{KeyHandle: tpm2.NamedHandle{Handle: authority.ObjectHandle, Name: authority.Name}, Digest: tpm2.TPM2BDigest{Buffer: sum[:]}, Signature: signedSign(t, signer, sum[:])}).Execute(tr)
	check(err)
	_, err = (tpm2.PolicyAuthorize{PolicySession: ps, ApprovedPolicy: tpm2.TPM2BDigest{Buffer: approved[:]}, KeySign: authority.Name, CheckTicket: ticket.Validation}).Execute(p)
	check(err)
	first := policyStateHash(make([]byte, 32), policyCCBytes(tpm2.TPMCCPolicyAuthorize), authority.Name.Buffer)
	if readPolicyStateDigest(t, tr, ps) != policyStateHash(first[:]) {
		t.Fatal("wrong policy digest")
	}
	_, err = (tpm2.FlushContext{FlushHandle: ps}).Execute(p)
	check(err)
	_, err = (tpm2.FlushContext{FlushHandle: authority.ObjectHandle}).Execute(tr)
	check(err)

	// Recover the sealed value and confirm the parent was persisted.
	primary, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}).Execute(tr)
	check(err)
	parent := tpm2.NamedHandle{Handle: primary.ObjectHandle, Name: primary.Name}
	data := []byte("synthetic application data")
	public := tpm2.TPMTPublic{Type: tpm2.TPMAlgKeyedHash, NameAlg: tpm2.TPMAlgSHA256, ObjectAttributes: tpm2.TPMAObject{FixedTPM: true, FixedParent: true, UserWithAuth: true, NoDA: true}}
	created, err := (tpm2.Create{
		ParentHandle: parent, InPublic: tpm2.New2B(public),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			Data: tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: data}),
		}},
	}).Execute(p)
	check(err)
	child, err := (tpm2.Load{ParentHandle: parent, InPublic: created.OutPublic, InPrivate: created.OutPrivate}).Execute(p)
	check(err)
	unsealed, err := (tpm2.Unseal{ItemHandle: tpm2.NamedHandle{Handle: child.ObjectHandle, Name: child.Name}}).Execute(p)
	check(err)
	if !bytes.Equal(unsealed.OutData.Buffer, data) {
		t.Fatal("wrong contents")
	}
	const slot = tpm2.TPMHandle(0x81000020)
	_, err = (tpm2.EvictControl{Auth: tpm2.TPMRHOwner, ObjectHandle: parent, PersistentHandle: slot}).Execute(p)
	check(err)
	read, err := (tpm2.ReadPublic{ObjectHandle: slot}).Execute(tr)
	check(err)
	if !bytes.Equal(read.Name.Buffer, parent.Name.Buffer) {
		t.Fatal("wrong persisted object")
	}
	for _, cc := range []tpm2.TPMCC{
		tpm2.TPMCCGetCapability, tpm2.TPMCCStartAuthSession, tpm2.TPMCCLoadExternal,
		tpm2.TPMCCPolicyAuthorize, tpm2.TPMCCFlushContext, tpm2.TPMCCCreate, tpm2.TPMCCLoad,
		tpm2.TPMCCUnseal, tpm2.TPMCCEvictControl,
	} {
		if !p.seen[cc] {
			t.Errorf("missing trailing-byte check for %#x", uint32(cc))
		}
	}
}
