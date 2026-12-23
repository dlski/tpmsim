// Signed attestations across the clock faults: every statement is a TPM2_Quote
// verified with the AK public key, with the attested clock state checked
// before and after a jump, a rollback, the recovery Reset and an unexpected
// reset.
package conformance_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/dlski/tpmsim/tpmsim"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// signedStatement is one verified signed attestation observation: who signed
// it and what clock state the signature covers.
type signedStatement struct {
	Signer  []byte // TPMS_ATTEST.qualifiedSigner: the AK name that signed
	Clock   uint64
	Reset   uint32
	Restart uint32
	Safe    bool
}

// quoteStatement collects one TPM2_Quote from ak, verifies its signature with
// the AK public key and returns the attested identity and clock state.
func quoteStatement(t *testing.T, tr transport.TPM, ak *tpm2.CreatePrimaryResponse, nonce []byte) signedStatement {
	t.Helper()
	qr, err := (tpm2.Quote{
		SignHandle:     tpm2.NamedHandle{Handle: ak.ObjectHandle, Name: ak.Name},
		QualifyingData: tpm2.TPM2BData{Buffer: nonce},
		InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
		PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{
			{Hash: tpm2.TPMAlgSHA256, PCRSelect: []byte{0x01, 0x00, 0x00}},
		}},
	}).Execute(tr)
	if err != nil {
		t.Fatalf("Quote: %v", err)
	}
	attest := tpm2.Marshal(qr.Quoted)[2:]
	at, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest)
	if err != nil {
		t.Fatalf("TPMS_ATTEST: %v", err)
	}
	if at.Magic != tpm2.TPMGeneratedValue || at.Type != tpm2.TPMSTAttestQuote {
		t.Fatalf("magic/type %x/%x, want %x/%x", at.Magic, at.Type, tpm2.TPMGeneratedValue, tpm2.TPMSTAttestQuote)
	}
	if !bytes.Equal(at.ExtraData.Buffer, nonce) {
		t.Fatalf("extraData %x, want %x", at.ExtraData.Buffer, nonce)
	}
	sum := sha256.Sum256(attest)
	if err := verifySignature(nil, nil, ak, tpm2.TPMAlgECC, sum[:], qr.Signature); err != nil {
		t.Fatalf("Quote signature: %v", err)
	}
	return signedStatement{
		Signer:  append([]byte(nil), at.QualifiedSigner.Buffer...),
		Clock:   at.ClockInfo.Clock,
		Reset:   at.ClockInfo.ResetCount,
		Restart: at.ClockInfo.RestartCount,
		Safe:    at.ClockInfo.Safe,
	}
}

// staleHandleErr reads ak's public area back and returns its error, to show
// that a start dropped the transient handle.
func staleHandleErr(tr transport.TPM, ak *tpm2.CreatePrimaryResponse) error {
	_, err := (tpm2.ReadPublic{ObjectHandle: ak.ObjectHandle}).Execute(tr)
	return err
}

// TestClockFaultsOnSignedStatements drives the clock faults through signed
// quotations: the signer identity (qualifiedSigner and AK name) and the
// attested clock, reset count, restart count and safe flag are checked before
// and after a jump, a rollback, the recovery Reset and an unexpected reset.
func TestClockFaultsOnSignedStatements(t *testing.T) {
	now := time.Date(2035, 5, 5, 5, 5, 5, 0, time.UTC)
	clock := func() time.Time { return now }
	s := newTPM(t, tpmsim.WithClock(clock), tpmsim.WithSeed([]byte("p01-clocks")))
	tr := s.Transport()

	// makeAK builds the endorsement-hierarchy restricted signing AK. The seed
	// is persistent, so every recreation has the same name.
	makeAK := func() *tpm2.CreatePrimaryResponse {
		return createPrimary(t, tr, tpm2.TPMRHEndorsement, akTemplate(tpm2.TPMAlgECC))
	}
	ak := makeAK()
	akName := append([]byte(nil), ak.Name.Buffer...)

	type row struct {
		name                   string
		wantClock              uint64
		wantReset, wantRestart uint32
		wantSafe               bool
		got                    signedStatement
	}
	rows := []*row{}
	observe := func(name string, wantClock uint64, wantReset, wantRestart uint32, wantSafe bool, key *tpm2.CreatePrimaryResponse) {
		t.Helper()
		st := quoteStatement(t, tr, key, []byte(name))
		rows = append(rows, &row{name: name, wantClock: wantClock, wantReset: wantReset,
			wantRestart: wantRestart, wantSafe: wantSafe, got: st})
	}
	// The qualification lists commands that the clock faults modify before.
	onlyCapability := func(r tpmsim.Request) bool { return r.Command == tpm2.TPMCCGetCapability }
	fire := func() {
		t.Helper()
		if _, err := (tpm2.GetCapability{
			Capability: tpm2.TPMCapTPMProperties, Property: uint32(tpm2.TPMPTManufacturer), PropertyCount: 1,
		}).Execute(tr); err != nil {
			t.Fatalf("GetCapability: %v", err)
		}
	}

	// Before any fault: manufacture leaves clock 0, reset 0, restart 0, safe.
	observe("manufacture", 0, 0, 0, true, ak)

	// An advancing pinned clock is attested as the elapsed milliseconds.
	now = now.Add(1500 * time.Millisecond)
	observe("clock advanced 1500ms", 1500, 0, 0, true, ak)

	// Clock jump: +750ms before a separate command. Safe stays YES.
	removeJump := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultClockJump, Delay: 750 * time.Millisecond, Times: 1, Match: onlyCapability})
	fire()
	removeJump()
	observe("after clock jump +750ms", 2250, 0, 0, true, ak)
	priorAccepted := rows[len(rows)-1].got.Clock

	// Clock rollback: -500ms before a separate command. The statement shows a
	// lower clock than the prior accepted one and safe = NO.
	removeRollback := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultClockRollback, Delay: 500 * time.Millisecond, Times: 1, Match: onlyCapability})
	fire()
	removeRollback()
	observe("after clock rollback -500ms", 1750, 0, 0, false, ak)
	if rows[len(rows)-1].got.Clock >= priorAccepted {
		t.Fatalf("rollback clock %d did not fall below the prior accepted %d", rows[len(rows)-1].got.Clock, priorAccepted)
	}

	// Recovery: advance the pinned clock past the lost time and Reset. The
	// transient AK is dropped, the same AK name is recreated and the fresh
	// statement is above the prior accepted clock with safe = YES again.
	now = now.Add(1000 * time.Millisecond)
	if err := s.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if err := staleHandleErr(tr, ak); !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("ReadPublic on the pre-Reset handle: %v, want TPM_RC_REFERENCE_H0", err)
	}
	ak = makeAK()
	if !bytes.Equal(ak.Name.Buffer, akName) {
		t.Fatalf("recreated AK name %x, want %x", ak.Name.Buffer, akName)
	}
	observe("after recovery Reset", 2750, 1, 0, true, ak)
	if rows[len(rows)-1].got.Clock <= priorAccepted {
		t.Fatalf("recovered clock %d not above the prior accepted %d", rows[len(rows)-1].got.Clock, priorAccepted)
	}

	// Unexpected reset: fired before a separately matched command. The old
	// transient handle answers TPM_RC_REFERENCE_H0, the reset counter rises by
	// one, safe = YES and the clock is not moved back.
	before := rows[len(rows)-1].got
	removeReset := s.Inject(tpmsim.Fault{Kind: tpmsim.FaultUnexpectedReset, Times: 1,
		Match: func(r tpmsim.Request) bool { return r.Command == tpm2.TPMCCReadPublic }})
	_, err := (tpm2.ReadPublic{ObjectHandle: ak.ObjectHandle}).Execute(tr)
	removeReset()
	if !errors.Is(err, tpm2.TPMRCReferenceH0) {
		t.Fatalf("ReadPublic after unexpected reset: %v, want TPM_RC_REFERENCE_H0", err)
	}
	ak = makeAK()
	if !bytes.Equal(ak.Name.Buffer, akName) {
		t.Fatalf("recreated AK name after unexpected reset %x, want %x", ak.Name.Buffer, akName)
	}
	observe("after unexpected reset", before.Clock, before.Reset+1, 0, true, ak)

	// Expected and observed table, then the checks.
	for _, r := range rows {
		t.Logf("%-30s clock=%d reset=%d restart=%d safe=%v signer=%x",
			r.name, r.got.Clock, r.got.Reset, r.got.Restart, r.got.Safe, r.got.Signer[:8])
	}
	for _, r := range rows {
		if r.got.Clock != r.wantClock || r.got.Reset != r.wantReset ||
			r.got.Restart != r.wantRestart || r.got.Safe != r.wantSafe {
			t.Errorf("%s: got clock=%d reset=%d restart=%d safe=%v, want clock=%d reset=%d restart=%d safe=%v",
				r.name, r.got.Clock, r.got.Reset, r.got.Restart, r.got.Safe,
				r.wantClock, r.wantReset, r.wantRestart, r.wantSafe)
		}
		if !bytes.Equal(r.got.Signer, akName) {
			t.Errorf("%s: qualifiedSigner %x, want the AK name %x", r.name, r.got.Signer, akName)
		}
	}

	// One event per fired fault, with the clock move recorded.
	ev := s.Events()
	if len(ev) != 3 {
		t.Fatalf("logged %d events (%+v), want jump, rollback and reset", len(ev), ev)
	}
	if ev[0].Kind != tpmsim.FaultClockJump || ev[0].Detail["clock_before"] != "1500" || ev[0].Detail["clock_after"] != "2250" {
		t.Errorf("jump event %+v", ev[0])
	}
	if ev[1].Kind != tpmsim.FaultClockRollback || ev[1].Detail["clock_before"] != "2250" || ev[1].Detail["clock_after"] != "1750" {
		t.Errorf("rollback event %+v", ev[1])
	}
	if ev[2].Kind != tpmsim.FaultUnexpectedReset || ev[2].Detail["command"] != "TPM2_ReadPublic" ||
		ev[2].Detail["clock_before"] != "2750" || ev[2].Detail["clock_after"] != "2750" {
		t.Errorf("unexpected reset event %+v", ev[2])
	}
}
