package refsim

import (
	"testing"

	"github.com/google/go-tpm/tpm2"
)

func TestStorageParentRole(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			primary := func(p tpm2.TPMTPublic) tpm2.NamedHandle {
				t.Helper()
				r, err := (tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(p)}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
				return tpm2.NamedHandle{Handle: r.ObjectHandle, Name: r.Name}
			}
			storage := primary(tpm2.ECCSRKTemplate)
			ak := primary(akTemplate(tpm2.TPMAlgECC))
			create := tpm2.Create{ParentHandle: ak, InPublic: tpm2.New2B(akTemplate(tpm2.TPMAlgECC))}
			_, err := create.Execute(tr)
			if got := protectedPolicyLockoutRC(err); got != 0x18a {
				t.Errorf("Create with signing parent: got %#x, want TPM_RC_TYPE on handle 1", got)
			}
			create.ParentHandle = storage
			child, err := create.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			load := tpm2.Load{ParentHandle: ak, InPrivate: child.OutPrivate, InPublic: child.OutPublic}
			_, err = load.Execute(tr)
			if got := protectedPolicyLockoutRC(err); got != 0x18a {
				t.Errorf("Load with signing parent: got %#x, want TPM_RC_TYPE on handle 1", got)
			}
			load.ParentHandle = storage
			if _, err := load.Execute(tr); err != nil {
				t.Fatal(err)
			}
			if err := objectAuthSizeSign(t, tr, ak, nil); err != nil {
				t.Fatal("original signing key unusable", err)
			}
		})
	}
}
