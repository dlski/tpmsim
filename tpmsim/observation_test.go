package tpmsim

import (
	"bytes"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func TestObservationStateDisabledAndDetachedRecords(t *testing.T) {
	var disabled observationState
	if disabled.assignLifetime() != 0 || disabled.assignLifetime() != 0 || disabled.nextLifetime != 0 {
		t.Fatal("disabled observation advanced lifetime")
	}
	disabled.traceAllocatedObject(&object{Name: []byte{1}})
	disabled.traceCreatedObject(&tpm2.TPMTPublic{}, 1)
	disabled.tracePCRChanges([]pcrChange{{value: []byte{1}}})

	o := observationState{enabled: true, active: &traceRecord{}}
	if got := o.assignLifetime(); got != 1 || o.assignLifetime() != 2 {
		t.Fatalf("lifetimes = %d/%d", got, o.nextLifetime)
	}

	name := []byte{1, 2, 3}
	obj := &object{Handle: 0x80000000, Lifetime: 2, ParentLifetime: 1, Name: name}
	o.traceAllocatedObject(obj)
	name[0] = 9

	sess := &session{Handle: 0x03000000, Lifetime: 2, Digest: []byte{4, 5, 6}}
	o.tracePolicyDigest(sess)
	sess.Digest[0] = 9

	value := []byte{7, 8}
	changes := []pcrChange{{bank: tpm2.TPMAlgSHA256, index: 2, value: value}}
	o.tracePCRChanges(changes)
	changes[0].value[0] = 9

	pub := nvCertTestAKTemplate(tpm2.TPMAlgECC)
	wantName, err := objectName(&pub)
	if err != nil {
		t.Fatal(err)
	}
	o.traceCreatedObject(&pub, 1)
	pub.Unique = tpm2.NewTPMUPublicID(tpm2.TPMAlgECC, &tpm2.TPMSECCPoint{})

	nv := &nvArea{Index: 0x01500001, Public: &tpm2.TPMSNVPublic{
		NVIndex: tpm2.TPMIRHNVIndex(0x01500001), NameAlg: tpm2.TPMAlgSHA256, DataSize: 4,
	}}
	o.traceNVDefined(nv)
	nv.Public.DataSize = 8

	rec := o.active
	if rec.effectCount != 5 {
		t.Fatalf("effects = %d, want 5", rec.effectCount)
	}
	if got := rec.effects[0].name[:rec.effects[0].nameLen]; !bytes.Equal(got, []byte{1, 2, 3}) {
		t.Fatalf("allocated name aliased source: %x", got)
	}
	if got := rec.effects[1].digest[:rec.effects[1].digestLen]; !bytes.Equal(got, []byte{4, 5, 6}) {
		t.Fatalf("policy digest aliased source: %x", got)
	}
	if got := rec.effects[2].digest[:rec.effects[2].digestLen]; !bytes.Equal(got, []byte{7, 8}) {
		t.Fatalf("pcr digest aliased source: %x", got)
	}
	if got := rec.effects[3].name[:rec.effects[3].nameLen]; !bytes.Equal(got, wantName) || rec.effects[3].parentLifetime != 1 {
		t.Fatalf("created object = %x parent %d, want %x/1", got, rec.effects[3].parentLifetime, wantName)
	}
	if got := rec.effects[4]; got.kind != traceEffectNVDefined || got.nvIndex != 0x01500001 || got.nvSize != 4 || !got.hasName {
		t.Fatalf("nv defined = %+v", got)
	}
}

func TestTracePCRExtendRecordsOnce(t *testing.T) {
	s, err := NewBuilder().Trace(8).With(WithSeed([]byte("observation-pcr-once"))).Open()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := (tpm2.PCRExtend{
		PCRHandle: tpm2.TPMHandle(16),
		Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{
			HashAlg: tpm2.TPMAlgSHA256, Digest: make([]byte, 32),
		}}},
	}).Execute(s.Transport()); err != nil {
		t.Fatal(err)
	}
	page, err := s.TraceAfter(0, 0)
	if err != nil || len(page.Records) != 1 {
		t.Fatalf("records = %d, err = %v", len(page.Records), err)
	}
	pcrEffects := 0
	for _, e := range page.Records[0].Effects {
		if e.Kind == inspect.EffectPCR {
			pcrEffects++
			if e.Bank != uint16(tpm2.TPMAlgSHA256) || e.PCRIndex != 16 || len(e.Digest) != 32 {
				t.Fatalf("unexpected pcr effect: %+v", e)
			}
		}
	}
	if pcrEffects != 1 {
		t.Fatalf("pcr effects = %d, want 1", pcrEffects)
	}
}
