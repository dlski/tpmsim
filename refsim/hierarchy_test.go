package refsim

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// TestHierarchyLifecycle controls the owner hierarchy, changes its
// authorization value and gates Clear before proving it removes ownership
// state. Every engine starts from a fresh disposable TPM.
func TestHierarchyLifecycle(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)

			// Disabling the owner hierarchy blocks new owner primaries.
			hierarchyRaw(t, tr, tpm2.TPMCCHierarchyControl,
				tpm2.TPMRHOwner, append(binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner)), 0))
			if _, err := (tpm2.CreatePrimary{
				PrimaryHandle: tpm2.TPMRHOwner,
				InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
			}).Execute(tr); !errors.Is(err, tpm2.TPMRCHierarchy) {
				t.Fatalf("owner CreatePrimary while disabled: %v, want TPM_RC_HIERARCHY", err)
			}
			// Only platform authorization may re-enable a disabled hierarchy.
			hierarchyRaw(t, tr, tpm2.TPMCCHierarchyControl,
				tpm2.TPMRHPlatform, append(binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner)), 1))

			// Change the owner password and confirm the old one stops working.
			ownerAuth := []byte("hierarchy-owner-secret")
			if _, err := (tpm2.HierarchyChangeAuth{
				AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
				NewAuth:    tpm2.TPM2BAuth{Buffer: ownerAuth},
			}).Execute(tr); err != nil {
				t.Fatalf("HierarchyChangeAuth: %v", err)
			}
			if _, err := (tpm2.HierarchyChangeAuth{
				AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
				NewAuth:    tpm2.TPM2BAuth{Buffer: []byte("unauthenticated")},
			}).Execute(tr); !errors.Is(err, tpm2.TPMRCBadAuth) {
				t.Fatalf("HierarchyChangeAuth without new auth: %v, want TPM_RC_BAD_AUTH", err)
			}

			// The new password authorizes creation of persistent ownership state.
			const idx = tpm2.TPMHandle(0x01500030)
			attrs := tpm2.TPMANV{OwnerRead: true, OwnerWrite: true, NoDA: true}
			owner := tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(ownerAuth)}
			if _, err := (tpm2.NVDefineSpace{
				AuthHandle: owner,
				PublicInfo: tpm2.New2B(tpm2.TPMSNVPublic{
					NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
					Attributes: attrs, DataSize: 8,
				}),
			}).Execute(tr); err != nil {
				t.Fatalf("NVDefineSpace with new owner auth: %v", err)
			}
			requireNVPublic(t, tr, idx, attrs, 8)

			// Disable Clear with platform authorization, refuse Clear, then
			// re-enable it. The refused Clear must preserve ownership state.
			hierarchyRaw(t, tr, tpm2.TPMCCClearControl,
				tpm2.TPMRHPlatform, []byte{1})
			if _, err := (tpm2.Clear{
				AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHPlatform, Auth: tpm2.PasswordAuth(nil)},
			}).Execute(tr); !errors.Is(err, tpm2.TPMRCDisabled) {
				t.Fatalf("Clear while disabled: %v, want TPM_RC_DISABLED", err)
			}
			requireNVPublic(t, tr, idx, attrs, 8)

			hierarchyRaw(t, tr, tpm2.TPMCCClearControl,
				tpm2.TPMRHPlatform, []byte{0})
			if _, err := (tpm2.Clear{
				AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHPlatform, Auth: tpm2.PasswordAuth(nil)},
			}).Execute(tr); err != nil {
				t.Fatalf("Clear after re-enabling: %v", err)
			}

			// Clear undefines owner NV indexes and resets the owner password.
			_, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
			wantHandleErrorAt(t, err, 1)
			if _, err := (tpm2.HierarchyChangeAuth{
				AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(ownerAuth)},
				NewAuth:    tpm2.TPM2BAuth{Buffer: []byte("after-clear")},
			}).Execute(tr); !errors.Is(err, tpm2.TPMRCBadAuth) {
				t.Fatalf("old owner auth after Clear: %v, want TPM_RC_BAD_AUTH", err)
			}
			if _, err := (tpm2.HierarchyChangeAuth{AuthHandle: tpm2.TPMRHOwner, NewAuth: tpm2.TPM2BAuth{Buffer: []byte("fresh-owner")}}).Execute(tr); err != nil {
				t.Fatalf("empty owner password after Clear: %v", err)
			}
		})
	}
}

// These commands lack typed wrappers in go-tpm v0.9.8.
func hierarchyRaw(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, auth tpm2.TPMHandle, params []byte) {
	t.Helper()
	session := tpm2.TPMSAuthCommand{Handle: tpm2.TPMRSPW}
	if rc := authResult(t, tr, cc, []tpm2.TPMHandle{auth}, []tpm2.TPMSAuthCommand{session}, params); rc != 0 {
		t.Fatalf("TPM2 command %#x: %v", uint32(cc), rc)
	}
}

func authResult(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, sessions []tpm2.TPMSAuthCommand, params []byte) tpm2.TPMRC {
	t.Helper()
	var area []byte
	for _, session := range sessions {
		area = append(area, tpm2.Marshal(session)...)
	}
	var cmd []byte
	cmd = binary.BigEndian.AppendUint16(cmd, uint16(tpm2.TPMSTSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, 0) // size, filled in below
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(cc))
	for _, h := range handles {
		cmd = binary.BigEndian.AppendUint32(cmd, uint32(h))
	}
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(len(area)))
	cmd = append(cmd, area...)
	cmd = append(cmd, params...)
	binary.BigEndian.PutUint32(cmd[2:6], uint32(len(cmd)))
	rsp, err := tr.Send(cmd)
	if err != nil {
		t.Fatalf("TPM2 command %#x: %v", uint32(cc), err)
	}
	if len(rsp) < 10 {
		t.Fatalf("TPM2 command %#x returned %d bytes", uint32(cc), len(rsp))
	}
	return tpm2.TPMRC(responseCode(rsp))
}

// A platform-created POLICY_DELETE index requires both the index policy
// and platform authorization. The ordinary deletion path must leave it intact.
func TestPlatformPolicyDelete(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const idx tpm2.TPMHandle = 0x01500311
			const cmd = tpm2.TPMCCNVUndefineSpaceSpecial
			policy := policyStateHash(make([]byte, 32), policyCCBytes(tpm2.TPMCCPolicyCommandCode), policyCCBytes(cmd))
			pub := tpm2.TPMSNVPublic{NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, DataSize: 8,
				AuthPolicy: tpm2.TPM2BDigest{Buffer: policy[:]},
				Attributes: tpm2.TPMANV{PlatformCreate: true, PolicyDelete: true, NoDA: true, PPRead: true, PPWrite: true},
			}
			if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHPlatform, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			read := tpm2.NVReadPublic{NVIndex: idx}
			info, err := read.Execute(tr)
			if err != nil {
				t.Fatal(err)
			}
			_, err = (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHPlatform, NVIndex: tpm2.NamedHandle{Handle: idx, Name: info.NVName}}).Execute(tr)
			if !errors.Is(err, tpm2.TPMRCAttributes) {
				t.Fatalf("ordinary deletion: %v", err)
			}
			if _, err := read.Execute(tr); err != nil {
				t.Fatal(err)
			}
			ps := startPolicyStateSession(t, tr, tpm2.TPMSEPolicy)
			if _, err := (tpm2.PolicyCommandCode{PolicySession: ps, Code: cmd}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			sessions := []tpm2.TPMSAuthCommand{{Handle: ps, Nonce: tpm2.TPM2BNonce{Buffer: make([]byte, 32)}}, {Handle: tpm2.TPMRSPW}}
			if rc := authResult(t, tr, cmd, []tpm2.TPMHandle{idx, tpm2.TPMRHPlatform}, sessions, nil); rc != 0 {
				t.Fatal(rc)
			}
			_, err = read.Execute(tr)
			wantHandleErrorAt(t, err, 1)
		})
	}
}
