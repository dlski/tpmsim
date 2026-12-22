package refsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

const (
	permanentFlagsOwnerAuth       = 0x001
	permanentFlagsEndorsementAuth = 0x002
	permanentFlagsLockoutAuth     = 0x004
	permanentFlagsAuthMask        = 0x007
	permanentFlagsDisableClear    = 0x100
	permanentFlagsInLockout       = 0x200
	permanentFlagsMask            = 0x307
	permanentFlagsReserved        = 0x0f8 // TPMA_PERMANENT bits 3-7
)

func permanentFlagsRaw(t *testing.T, tr transport.TPM, cc tpm2.TPMCC, handles []tpm2.TPMHandle, sessions []tpm2.TPMSAuthCommand, params []byte) tpm2.TPMRC {
	t.Helper()
	var area []byte
	for _, session := range sessions {
		area = append(area, tpm2.Marshal(session)...)
	}
	var cmd []byte
	cmd = binary.BigEndian.AppendUint16(cmd, uint16(tpm2.TPMSTSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, 0)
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
	return tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:10]))
}

func permanentFlagsDAParams(maxTries, recovery, lockoutRecovery uint32) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint32(out[0:4], maxTries)
	binary.BigEndian.PutUint32(out[4:8], recovery)
	binary.BigEndian.PutUint32(out[8:12], lockoutRecovery)
	return out
}

func permanentFlagsProperty(t *testing.T, tr transport.TPM) uint32 {
	t.Helper()
	rsp, err := (tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTPermanent),
		PropertyCount: 1,
	}).Execute(tr)
	if err != nil {
		t.Fatalf("GetCapability(TPM_PT_PERMANENT): %v", err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil {
		t.Fatalf("decode TPM_PT_PERMANENT: %v", err)
	}
	if len(props.TPMProperty) != 1 || props.TPMProperty[0].Property != tpm2.TPMPTPermanent {
		t.Fatalf("TPM_PT_PERMANENT response = %+v", props.TPMProperty)
	}
	return props.TPMProperty[0].Value
}

func permanentFlagsCheck(t *testing.T, tr transport.TPM, stage string, want uint32) {
	t.Helper()
	got := permanentFlagsProperty(t, tr)
	if extra := got & permanentFlagsReserved; extra != 0 {
		t.Fatalf("%s: reserved TPMA_PERMANENT bits 3-7 set: %#x (full %#x)", stage, extra, got)
	}
	if masked := got & permanentFlagsMask; masked != want {
		t.Fatalf("%s: TPM_PT_PERMANENT masked = %#x (full %#x), want %#x", stage, masked, got, want)
	}
}

func permanentFlagsNVName(t *testing.T, tr transport.TPM, idx tpm2.TPMHandle) []byte {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
	if err != nil {
		t.Fatalf("NV_ReadPublic(%#x): %v", uint32(idx), err)
	}
	if len(rsp.NVName.Buffer) == 0 {
		t.Fatalf("NV_ReadPublic(%#x) returned an empty Name", uint32(idx))
	}
	return append([]byte(nil), rsp.NVName.Buffer...)
}

func TestPermanentFlags(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)

			permanentFlagsCheck(t, tr, "initial", 0)

			// A DA-protected NV index lets an ordinary failed authorization enter lockout.
			const idx tpm2.TPMHandle = 0x01500042
			nvSecret := []byte("pf-nv-secret")
			data := []byte("flags!!")
			attrs := tpm2.TPMANV{OwnerWrite: true, AuthRead: true}
			pub := tpm2.TPMSNVPublic{
				NVIndex: tpm2.TPMIRHNVIndex(idx), NameAlg: tpm2.TPMAlgSHA256,
				Attributes: attrs, DataSize: uint16(len(data)),
			}
			if _, err := (tpm2.NVDefineSpace{
				AuthHandle: tpm2.TPMRHOwner,
				Auth:       tpm2.TPM2BAuth{Buffer: nvSecret},
				PublicInfo: tpm2.New2B(pub),
			}).Execute(tr); err != nil {
				t.Fatalf("NV_DefineSpace: %v", err)
			}
			name := permanentFlagsNVName(t, tr, idx)
			if _, err := (tpm2.NVWrite{
				AuthHandle: tpm2.TPMRHOwner,
				NVIndex:    tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: name}},
				Data:       tpm2.TPM2BMaxNVBuffer{Buffer: data},
			}).Execute(tr); err != nil {
				t.Fatalf("NV_Write: %v", err)
			}
			name = permanentFlagsNVName(t, tr, idx)

			if rc := permanentFlagsRaw(t, tr, tpm2.TPMCCDictionaryAttackParameters,
				[]tpm2.TPMHandle{tpm2.TPMRHLockout},
				[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}},
				permanentFlagsDAParams(1, 1000, 1000)); rc != 0 {
				t.Fatalf("DictionaryAttackParameters rc=%#x", uint32(rc))
			}

			// Preserve the existing hierarchy-auth bits 0-2.
			ownerSecret := []byte("pf-owner")
			endorsementSecret := []byte("pf-endorsement")
			lockoutSecret := []byte("pf-lockout")
			for _, tc := range []struct {
				stage  string
				h      tpm2.TPMHandle
				secret []byte
				want   uint32
			}{
				{"owner auth", tpm2.TPMRHOwner, ownerSecret, permanentFlagsOwnerAuth},
				{"endorsement auth", tpm2.TPMRHEndorsement, endorsementSecret, permanentFlagsOwnerAuth | permanentFlagsEndorsementAuth},
				{"lockout auth", tpm2.TPMRHLockout, lockoutSecret, permanentFlagsAuthMask},
			} {
				if _, err := (tpm2.HierarchyChangeAuth{
					AuthHandle: tc.h,
					NewAuth:    tpm2.TPM2BAuth{Buffer: tc.secret},
				}).Execute(tr); err != nil {
					t.Fatalf("%s: HierarchyChangeAuth: %v", tc.stage, err)
				}
				permanentFlagsCheck(t, tr, tc.stage, tc.want)
			}

			if rc := permanentFlagsRaw(t, tr, tpm2.TPMCCClearControl,
				[]tpm2.TPMHandle{tpm2.TPMRHPlatform},
				[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}},
				[]byte{1}); rc != 0 {
				t.Fatalf("ClearControl(disable) rc=%#x", uint32(rc))
			}
			permanentFlagsCheck(t, tr, "clear disabled", permanentFlagsAuthMask|permanentFlagsDisableClear)

			// One failed authorization reaches the configured threshold and enters lockout.
			_, err := (tpm2.NVRead{
				AuthHandle: tpm2.AuthHandle{
					Handle: idx, Name: tpm2.TPM2BName{Buffer: name},
					Auth: tpm2.PasswordAuth([]byte("wrong-nv-secret")),
				},
				NVIndex: tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: name}},
				Size:    uint16(len(data)),
			}).Execute(tr)
			if !errors.Is(err, tpm2.TPMRCAuthFail) {
				t.Fatalf("failed NV_Read: %v, want TPM_RC_AUTH_FAIL", err)
			}
			permanentFlagsCheck(t, tr, "clear disabled and lockout",
				permanentFlagsAuthMask|permanentFlagsDisableClear|permanentFlagsInLockout)

			// Administrative recovery leaves lockout without disturbing disableClear.
			if rc := permanentFlagsRaw(t, tr, tpm2.TPMCCDictionaryAttackLockReset,
				[]tpm2.TPMHandle{tpm2.TPMRHLockout},
				[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW, Authorization: tpm2.TPM2BData{Buffer: lockoutSecret}}},
				nil); rc != 0 {
				t.Fatalf("DictionaryAttackLockReset rc=%#x", uint32(rc))
			}
			permanentFlagsCheck(t, tr, "lockout left", permanentFlagsAuthMask|permanentFlagsDisableClear)

			rsp, err := (tpm2.NVRead{
				AuthHandle: tpm2.AuthHandle{
					Handle: idx, Name: tpm2.TPM2BName{Buffer: name},
					Auth: tpm2.PasswordAuth(nvSecret),
				},
				NVIndex: tpm2.NamedHandle{Handle: idx, Name: tpm2.TPM2BName{Buffer: name}},
				Size:    uint16(len(data)),
			}).Execute(tr)
			if err != nil {
				t.Fatalf("NV_Read after lockout recovery: %v", err)
			}
			if !bytes.Equal(rsp.Data.Buffer, data) {
				t.Fatalf("NV_Read after lockout recovery = %q, want %q", rsp.Data.Buffer, data)
			}

			if rc := permanentFlagsRaw(t, tr, tpm2.TPMCCClearControl,
				[]tpm2.TPMHandle{tpm2.TPMRHPlatform},
				[]tpm2.TPMSAuthCommand{{Handle: tpm2.TPMRSPW}},
				[]byte{0}); rc != 0 {
				t.Fatalf("ClearControl(enable) rc=%#x", uint32(rc))
			}
			permanentFlagsCheck(t, tr, "clear enabled", permanentFlagsAuthMask)
		})
	}
}
