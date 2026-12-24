package conformance_test

import (
	"testing"

	"github.com/dlski/tpmsim/tpmsim/mlkem768"
	"github.com/google/go-tpm/tpm2"
)

func TestMLKEMParentRoles(t *testing.T) {
	tr := kemDevice(t).Transport()
	ak := createPrimary(t, tr, tpm2.TPMRHOwner, akTemplate(tpm2.TPMAlgECC))
	srk := createPrimary(t, tr, tpm2.TPMRHOwner, tpm2.ECCSRKTemplate)
	signing := tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name}
	storage := tpm2.NamedHandle{Handle: srk.ObjectHandle, Name: srk.Name}
	for _, tc := range []struct {
		name  string
		child tpm2.TPM2BPublic
	}{
		{"ECC", tpm2.New2B(akTemplate(tpm2.TPMAlgECC))},
		{"ML-KEM", mlkem768.Template().TPM2B()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			create := tpm2.Create{ParentHandle: signing, InPublic: tc.child}
			_, err := create.Execute(tr)
			kemRC(t, err, 0x18a)
			create.ParentHandle = storage
			child, err := create.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			load := tpm2.Load{ParentHandle: signing, InPublic: child.OutPublic, InPrivate: child.OutPrivate}
			_, err = load.Execute(tr)
			kemRC(t, err, 0x18a)
			load.ParentHandle = storage
			loaded, err := load.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := (tpm2.FlushContext{FlushHandle: loaded.ObjectHandle}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			quoteStatement(t, tr, ak, []byte("sign after refusal"))
		})
	}
}
