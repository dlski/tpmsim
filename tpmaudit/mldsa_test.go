package tpmaudit

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/dlski/tpmsim/tpmsim/mldsa65"
	"github.com/google/go-tpm/tpm2"
)

func TestMLDSARefusalAndRetry(t *testing.T) {
	d, err := tpmsim.NewBuilder().WithMLDSA().Trace(32).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tr := d.Transport()
	secret := []byte("signer-secret-marker-001")
	wrong := []byte("reader-secret-marker-002")
	data := []byte("stored-secret-marker-003")
	nonce := []byte("caller-secret-marker-004")
	ak, err := (tpm2.CreatePrimary{
		PrimaryHandle: tpm2.TPMRHOwner, InPublic: mldsa65.Template().TPM2B(),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: secret}}},
	}).Execute(tr)
	if err != nil {
		t.Fatal(err)
	}
	key := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	if _, _, err := mldsa65.Quote(tr, key, tpm2.PasswordAuth(secret), nonce, tpm2.TPMLPCRSelection{}); err != nil {
		t.Fatal(err)
	}
	idx := tpm2.TPMHandle(0x01500110)
	nv := tpm2.TPMSNVPublic{NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, DataSize: 1024,
		Attributes: tpm2.TPMANV{OwnerWrite: true, AuthRead: true, NoDA: true}}
	if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(nv)}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	index := func() tpm2.NamedHandle {
		info, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
		if err != nil {
			t.Fatal(err)
		}
		return tpm2.NamedHandle{Handle: idx, Name: info.NVName}
	}
	if _, err := (tpm2.NVWrite{AuthHandle: tpm2.TPMRHOwner, NVIndex: index(), Data: tpm2.TPM2BMaxNVBuffer{Buffer: data}}).Execute(tr); err != nil {
		t.Fatal(err)
	}
	current := index()
	certify := func(auth []byte, size uint16) error {
		signer := tpm2.AuthHandle{Handle: key.Handle, Name: key.Name, Auth: tpm2.PasswordAuth(secret)}
		reader := tpm2.AuthHandle{Handle: idx, Name: current.Name, Auth: tpm2.PasswordAuth(auth)}
		_, _, err := mldsa65.NVCertify(tr, signer, reader, current, nonce, size, 0)
		return err
	}
	if err := certify(wrong, 1024); err != tpm2.TPMRC(0xaa2) {
		t.Fatalf("reader refusal %v", err)
	}
	if err := certify(nil, 1024); err != tpm2.TPMRC(0x3d5) {
		t.Fatalf("size refusal %v", err)
	}
	if err := certify(nil, 0); err != nil {
		t.Fatal(err)
	}

	h := Handler(d)
	c := readView(t, h, 200)
	var signer string
	var attempts []auditEvent
	for _, ev := range c.Events {
		switch ev.Name {
		case "TPM2_Quote":
			signer = ev.QuoteSigner
		case "TPM2_NV_Certify":
			attempts = append(attempts, ev)
		}
	}
	if signer == "" || !slices.ContainsFunc(c.Items, func(item auditItem) bool {
		return item.ID == signer && strings.Contains(item.Title, "ML-DSA-65")
	}) {
		t.Fatal("quote signer missing from live objects")
	}
	if len(attempts) != 3 || !attempts[0].Failed || !attempts[1].Failed || attempts[2].Result != "TPM_RC_SUCCESS" {
		t.Fatalf("wrong NV retry sequence: %+v", attempts)
	}
	for _, ev := range attempts {
		if !slices.Contains(ev.Refs, signer) {
			t.Fatal("lost signer reference")
		}
	}
	requireContains(t, "reader", attempts[0].Reason, "session 2")
	requireContains(t, "size", attempts[1].Reason, "Parameter 3 (size)", "digest")

	snap, page, err := d.Capture(32)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]any{snap, page})
	if err != nil {
		t.Fatal(err)
	}
	requireRedacted(t, "snapshot and trace", raw, secret, wrong, data, nonce)
	for _, path := range []string{"/audit/capture", "/supervisor", "/commands", "/keys", "/registers"} {
		res := serve(t, h, "GET", path)
		if res.Code != 200 {
			t.Fatalf("%s returned %d", path, res.Code)
		}
		requireRedacted(t, path, res.Body.Bytes(), secret, wrong, data, nonce)
		if path == "/supervisor" {
			requireContains(t, path, res.Body.String(), "Parameter 3 (size)", "session 2")
		}
	}
}

func requireRedacted(t *testing.T, where string, body []byte, markers ...[]byte) {
	t.Helper()
	for _, marker := range markers {
		for _, value := range []string{string(marker), hex.EncodeToString(marker), strings.ToUpper(hex.EncodeToString(marker)), base64.StdEncoding.EncodeToString(marker)} {
			if bytes.Contains(body, []byte(value)) {
				t.Fatalf("private marker in %s", where)
			}
		}
	}
}
