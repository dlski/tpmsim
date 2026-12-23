package conformance_test

import (
	"bytes"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// This test relies on go-tpm v0.9.8 reading the original Auth slice during
// HMACSession response validation. Update that buffer only after the request
// has used the old credential.
type changedCredential struct {
	tpm2.Session
	current, next []byte
}

func (s changedCredential) Validate(rc tpm2.TPMRC, cc tpm2.TPMCC, parms []byte, names []tpm2.TPM2BName, index int, auth *tpm2.TPMSAuthResponse) error {
	clear(s.current)
	copy(s.current, s.next)
	return s.Session.Validate(rc, cc, parms, names, index, auth)
}

func TestHierarchyResponseCredential(t *testing.T) {
	for _, tc := range []struct {
		name            string
		handle          tpm2.TPMHandle
		bound, clearTPM bool
	}{
		{"change owner", tpm2.TPMRHOwner, false, false},
		{"change bound owner", tpm2.TPMRHOwner, true, false},
		{"clear resets lockout", tpm2.TPMRHLockout, false, true},
		{"clear preserves platform", tpm2.TPMRHPlatform, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := openBasicPlatform(t).Transport()
			old, next := []byte("first"), []byte("next")
			change := func(auth tpm2.Session, value []byte) error {
				_, err := (tpm2.HierarchyChangeAuth{
					AuthHandle: tpm2.AuthHandle{Handle: tc.handle, Auth: auth},
					NewAuth:    tpm2.TPM2BAuth{Buffer: value},
				}).Execute(tr)
				return err
			}
			if err := change(tpm2.PasswordAuth(nil), old); err != nil {
				t.Fatal(err)
			}
			current := bytes.Clone(old)
			opts := []tpm2.AuthOption{tpm2.Auth(current)}
			if tc.bound {
				opts = append(opts, tpm2.Bound(tc.handle, tpm2.HandleName(tc.handle), old))
			}
			session, closeSession, err := tpm2.HMACSession(tr, tpm2.TPMAlgSHA256, 16, opts...)
			if err != nil {
				t.Fatal(err)
			}
			defer closeSession()
			if tc.clearTPM {
				next = nil
				if tc.handle == tpm2.TPMRHPlatform {
					next = old
				}
				_, err = (tpm2.Clear{AuthHandle: tpm2.AuthHandle{
					Handle: tc.handle, Auth: changedCredential{session, current, next},
				}}).Execute(tr)
			} else {
				err = change(changedCredential{session, current, next}, next)
			}
			if err != nil {
				t.Errorf("authenticated response: %v", err)
			}
			if err := change(tpm2.PasswordAuth(next), nil); err != nil {
				t.Fatalf("committed credential: %v", err)
			}
		})
	}
}
