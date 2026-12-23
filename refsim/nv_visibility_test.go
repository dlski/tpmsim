package refsim

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// TestNVHandleVisibility checks that disabling access preserves the inventory.
func TestNVHandleVisibility(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const idx = variableNVInventoryOrdinary
			pub := tpm2.TPMSNVPublic{NVIndex: idx, NameAlg: tpm2.TPMAlgSHA256, Attributes: tpm2.TPMANV{OwnerRead: true, OwnerWrite: true}, DataSize: 4}
			if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			count := variableNVInventoryProperty(t, tr, tpm2.TPMPTHRNVIndex)
			check := func(stage string, accessible bool) {
				t.Helper()
				got := slices.Contains(variableNVInventoryHandles(t, tr), idx)
				if !got {
					t.Fatalf("%s: index missing from handle list", stage)
				}
				_, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(tr)
				if !accessible {
					wantHandleErrorAt(t, err, 1)
				} else if err != nil {
					t.Fatalf("%s: NV_ReadPublic: %v", stage, err)
				}
				if n := variableNVInventoryProperty(t, tr, tpm2.TPMPTHRNVIndex); n != count {
					t.Fatalf("%s: inventory changed from %d to %d", stage, count, n)
				}
			}
			check("initial", true)
			owner := binary.BigEndian.AppendUint32(nil, uint32(tpm2.TPMRHOwner))
			hierarchyRaw(t, tr, tpm2.TPMCCHierarchyControl, tpm2.TPMRHOwner, append(owner, 0))
			check("disabled", false)
			hierarchyRaw(t, tr, tpm2.TPMCCHierarchyControl, tpm2.TPMRHPlatform, append(owner, 1))
			check("restored", true)
		})
	}
}

// A new owner definition at the former RSA EK certificate index follows
// ordinary owner lifetime rules. Bare reference devices may lack the certificate.
func TestNVReusedEKIndex(t *testing.T) {
	for _, engine := range stateEngines() {
		t.Run(engine, func(t *testing.T) {
			tr := stateEngine(t, engine)
			const ek = tpm2.TPMHandle(0x01c00002)
			read := tpm2.NVReadPublic{NVIndex: ek}
			if p, err := read.Execute(tr); err == nil {
				_, err = (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHPlatform, NVIndex: tpm2.NamedHandle{Handle: ek, Name: p.NVName}}).Execute(tr)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				wantHandleErrorAt(t, err, 1)
			}
			pub := tpm2.TPMSNVPublic{NVIndex: ek, NameAlg: tpm2.TPMAlgSHA256, Attributes: tpm2.TPMANV{OwnerWrite: true, OwnerRead: true}, DataSize: 1}
			if _, err := (tpm2.NVDefineSpace{AuthHandle: tpm2.TPMRHOwner, PublicInfo: tpm2.New2B(pub)}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			if _, err := read.Execute(tr); err != nil {
				t.Fatal(err)
			}
			if _, err := (tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}).Execute(tr); err != nil {
				t.Fatal(err)
			}
			_, err := read.Execute(tr)
			wantHandleErrorAt(t, err, 1)
		})
	}
}
