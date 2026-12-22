package refsim

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// Transfer in both directions. The receiving TPM keeps its storage key.
// The sender sees only its public area and returns the standard duplicate.
func TestMigrationRoundTrip(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			migrateKey(t, tr, tr)
		})
		if engine == "platform" {
			continue
		}
		t.Run("platform-to-"+engine, func(t *testing.T) {
			migrateKey(t, stateEngine(t, "platform"), stateEngine(t, engine))
		})
		t.Run(engine+"-to-platform", func(t *testing.T) {
			migrateKey(t, stateEngine(t, engine), stateEngine(t, "platform"))
		})
	}
}

func migrateKey(t *testing.T, src, dst transport.TPM) {
	t.Helper()
	firstParent, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner,
		InPublic:      tpm2.New2B(tpm2.RSASRKTemplate),
	}).Execute(src)
	if err != nil {
		t.Fatalf("CreatePrimary(first parent): %v", err)
	}
	secondParent, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHEndorsement,
		InPublic:      tpm2.New2B(tpm2.RSASRKTemplate),
	}).Execute(dst)
	if err != nil {
		t.Fatalf("CreatePrimary(second parent): %v", err)
	}
	if bytes.Equal(firstParent.Name.Buffer, secondParent.Name.Buffer) {
		t.Fatal("storage parents unexpectedly have the same Name")
	}
	sourceParent := tpm2.NamedHandle{Handle: firstParent.ObjectHandle, Name: firstParent.Name}
	destinationParent := tpm2.NamedHandle{Handle: secondParent.ObjectHandle, Name: secondParent.Name}
	target := destinationParent
	if src != dst {
		external, err := (tpm2.LoadExternal{InPublic: secondParent.OutPublic, Hierarchy: tpm2.TPMRHNull}).Execute(src)
		if err != nil {
			t.Fatalf("LoadExternal(destination parent): %v", err)
		}
		if !bytes.Equal(external.Name.Buffer, destinationParent.Name.Buffer) {
			t.Fatal("destination parent Name changed")
		}
		target = tpm2.NamedHandle{Handle: external.ObjectHandle, Name: external.Name}
	}

	password := []byte("migration-round-trip-auth")
	pub, dup := duplicateChild(t, src, sourceParent, target, password)
	loaded := importChild(t, dst, destinationParent, pub, dup)
	verifyMigratedSigner(t, dst, loaded, pub, password)
}

func duplicateChild(t *testing.T, src transport.TPM, sourceParent, target tpm2.NamedHandle, password []byte) (tpm2.TPM2BPublic, *tpm2.DuplicateResponse) {
	t.Helper()
	// Before the child exists we can pin the receiving parent. The
	// session also checks both Names at the actual Duplicate command.
	policy := policyStateHash(make([]byte, 32), policyCCBytes(tpm2.TPMCCPolicyDuplicationSelect), target.Name.Buffer, []byte{0})
	child := akTemplate(tpm2.TPMAlgECC)
	child.ObjectAttributes = tpm2.TPMAObject{SensitiveDataOrigin: true, UserWithAuth: true, SignEncrypt: true}
	child.AuthPolicy = tpm2.TPM2BDigest{Buffer: policy[:]}

	created, err := (tpm2.Create{
		ParentHandle: sourceParent,
		InPublic:     tpm2.New2B(child),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: password},
		}},
	}).Execute(src)
	if err != nil {
		t.Fatalf("Create child: %v", err)
	}
	original, err := (tpm2.Load{
		ParentHandle: sourceParent,
		InPrivate:    created.OutPrivate,
		InPublic:     created.OutPublic,
	}).Execute(src)
	if err != nil {
		t.Fatalf("Load child under first parent: %v", err)
	}
	originalPub, err := created.OutPublic.Contents()
	if err != nil {
		t.Fatalf("decode original public: %v", err)
	}
	wantName, err := tpm2.ObjectName(originalPub)
	if err != nil {
		t.Fatalf("ObjectName(original): %v", err)
	}

	if !bytes.Equal(original.Name.Buffer, wantName.Buffer) {
		t.Fatal("child Name differs from its public area")
	}
	nullSym := tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}
	sess, closeSess, err := tpm2.PolicySession(src, tpm2.TPMAlgSHA256, 16)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSess()
	if _, err := (tpm2.PolicyDuplicationSelect{PolicySession: sess.Handle(), ObjectName: original.Name, NewParentName: target.Name, IncludeObject: false}).Execute(src); err != nil {
		t.Fatal(err)
	}
	if got := readPolicyStateDigest(t, src, sess.Handle()); got != policy {
		t.Fatalf("destination policy %x, want %x", got, policy)
	}
	request := tpm2.Duplicate{
		ObjectHandle:    tpm2.AuthHandle{Handle: original.ObjectHandle, Name: original.Name, Auth: sess},
		NewParentHandle: sourceParent, Symmetric: nullSym,
	}
	if _, err := request.Execute(src); !errors.Is(err, tpm2.TPMRCPolicyFail) {
		t.Fatalf("wrong destination: %v", err)
	}
	request.NewParentHandle = target
	dup, err := request.Execute(src)
	if err != nil {
		t.Fatalf("Duplicate to second parent: %v", err)
	}
	if len(dup.EncryptionKeyOut.Buffer) != 0 || len(dup.Duplicate.Buffer) == 0 || len(dup.OutSymSeed.Buffer) == 0 {
		t.Fatalf("Duplicate wrapper shape: keyOut=%d duplicate=%d seed=%d",
			len(dup.EncryptionKeyOut.Buffer), len(dup.Duplicate.Buffer), len(dup.OutSymSeed.Buffer))
	}

	// Release the original child and its parent before importing.
	if _, err := (tpm2.FlushContext{FlushHandle: original.ObjectHandle}).Execute(src); err != nil {
		t.Fatalf("FlushContext(original): %v", err)
	}
	if _, err := (tpm2.FlushContext{FlushHandle: sourceParent.Handle}).Execute(src); err != nil {
		t.Fatalf("FlushContext(first parent): %v", err)
	}

	return created.OutPublic, dup
}

func importChild(t *testing.T, dst transport.TPM, destinationParent tpm2.NamedHandle, pub tpm2.TPM2BPublic, dup *tpm2.DuplicateResponse) *tpm2.LoadResponse {
	t.Helper()
	originalPub, err := pub.Contents()
	if err != nil {
		t.Fatal(err)
	}
	wantName, err := tpm2.ObjectName(originalPub)
	if err != nil {
		t.Fatal(err)
	}
	nullSym := tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull}
	request := tpm2.Import{
		ParentHandle: destinationParent,
		ObjectPublic: pub,
		Duplicate:    dup.Duplicate,
		InSymSeed:    dup.OutSymSeed,
		Symmetric:    nullSym,
	}
	bad := request
	bad.Duplicate.Buffer = bytes.Clone(request.Duplicate.Buffer)
	bad.Duplicate.Buffer[len(bad.Duplicate.Buffer)-1] ^= 1
	if _, err := bad.Execute(dst); !errors.Is(err, tpm2.TPMRCIntegrity) {
		t.Fatalf("damaged duplicate: %v", err)
	}
	imported, err := request.Execute(dst)
	if err != nil {
		t.Fatalf("Import under second parent: %v", err)
	}
	loaded, err := (tpm2.Load{
		ParentHandle: destinationParent,
		InPrivate:    imported.OutPrivate,
		InPublic:     pub,
	}).Execute(dst)
	if err != nil {
		t.Fatalf("Load imported key: %v", err)
	}
	if !bytes.Equal(loaded.Name.Buffer, wantName.Buffer) {
		t.Errorf("imported Name = %x, want preserved %x", loaded.Name.Buffer, wantName.Buffer)
	}

	return loaded
}

func verifyMigratedSigner(t *testing.T, dst transport.TPM, loaded *tpm2.LoadResponse, pub tpm2.TPM2BPublic, password []byte) {
	t.Helper()
	originalPub, err := pub.Contents()
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("migration-imported-signature")
	h, err := (tpm2.Hash{
		Data:      tpm2.TPM2BMaxBuffer{Buffer: payload},
		HashAlg:   tpm2.TPMAlgSHA256,
		Hierarchy: tpm2.TPMRHOwner,
	}).Execute(dst)
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	wantDigest := sha256.Sum256(payload)
	if !bytes.Equal(h.OutHash.Buffer, wantDigest[:]) {
		t.Fatalf("Hash digest = %x, want %x", h.OutHash.Buffer, wantDigest[:])
	}
	sig, err := (tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: loaded.ObjectHandle, Name: loaded.Name, Auth: tpm2.PasswordAuth(password)},
		Digest:     tpm2.TPM2BDigest{Buffer: h.OutHash.Buffer},
		Validation: h.Validation,
	}).Execute(dst)
	if err != nil {
		t.Fatalf("Sign with imported key: %v", err)
	}
	es, err := sig.Signature.Signature.ECDSA()
	if err != nil {
		t.Fatalf("ECDSA signature details: %v", err)
	}
	pubKey, err := tpm2.Pub(*originalPub)
	if err != nil {
		t.Fatalf("Pub(original): %v", err)
	}
	ecPub, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("original public key type = %T, want *ecdsa.PublicKey", pubKey)
	}
	r := new(big.Int).SetBytes(es.SignatureR.Buffer)
	s := new(big.Int).SetBytes(es.SignatureS.Buffer)
	if !ecdsa.Verify(ecPub, h.OutHash.Buffer, r, s) {
		t.Fatal("imported key signature does not verify under the original public key")
	}
}
