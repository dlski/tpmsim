package tpmsim

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/dlski/tpmsim/tpmsim/inspect"
	"github.com/google/go-tpm/tpm2"
)

func nvStoreTestOpen(t *testing.T, trace bool, seed string, image []byte) *TPM {
	t.Helper()
	b := NewBuilder().Profile(DefaultProfile().WithPlatformCommands()).
		With(WithSeed([]byte(seed)), WithState(image))
	if trace {
		b.Trace(64)
	}
	s, err := b.Open()
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func nvStoreTestLast(t *testing.T, s *TPM) inspect.Record {
	t.Helper()
	page, err := s.TraceAfter(0, 0)
	if err != nil {
		t.Fatalf("TraceAfter: %v", err)
	}
	if len(page.Records) == 0 {
		t.Fatal("trace has no records")
	}
	return page.Records[len(page.Records)-1]
}

func nvStoreTestWrittenEffects(rec inspect.Record) int {
	n := 0
	for _, e := range rec.Effects {
		if e.Kind == inspect.EffectNVWritten {
			n++
		}
	}
	return n
}

func nvStoreTestNamed(t *testing.T, s *TPM, idx tpm2.TPMHandle) tpm2.NamedHandle {
	t.Helper()
	rsp, err := (tpm2.NVReadPublic{NVIndex: idx}).Execute(s.Transport())
	if err != nil {
		t.Fatalf("NV_ReadPublic(0x%x): %v", uint32(idx), err)
	}
	return tpm2.NamedHandle{Handle: idx, Name: rsp.NVName}
}

func TestNVStoreWritePathsTraceAndRefusals(t *testing.T) {
	for _, trace := range []bool{false, true} {
		name := "trace off"
		if trace {
			name = "trace on"
		}
		t.Run(name, func(t *testing.T) {
			s := nvStoreTestOpen(t, trace, "nv-store-write-paths", nil)
			const (
				ordinary = tpm2.TPMHandle(0x01500301)
				counter  = tpm2.TPMHandle(0x01500302)
				bits     = tpm2.TPMHandle(0x01500303)
				extend   = tpm2.TPMHandle(0x01500304)
				locked   = tpm2.TPMHandle(0x01500305)
			)
			attrs := nvSpecialAttrs(tpm2.TPMNTOrdinary)
			ord := defineNVSpecial(t, s, ordinary, tpm2.TPMNTOrdinary, tpm2.TPMAlgSHA256, 8, attrs)
			cnt := defineNVSpecial(t, s, counter, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))
			bitsNamed := defineNVSpecial(t, s, bits, tpm2.TPMNTBits, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTBits))
			ext := defineNVSpecial(t, s, extend, tpm2.TPMNTExtend, tpm2.TPMAlgSHA256, 32, nvSpecialAttrs(tpm2.TPMNTExtend))
			lockedNamed := defineNVSpecial(t, s, locked, tpm2.TPMNTOrdinary, tpm2.TPMAlgSHA256, 8, tpm2.TPMANV{
				OwnerRead: true, OwnerWrite: true, AuthRead: true, AuthWrite: true, WriteDefine: true, NoDA: true,
			})

			checkWrite := func(label string, cc tpm2.TPMCC, do func() error) {
				t.Helper()
				if err := do(); err != nil {
					t.Fatalf("%s: %v", label, err)
				}
				if trace {
					if got := nvStoreTestWrittenEffects(nvStoreTestLast(t, s)); got != 1 {
						t.Fatalf("%s: nv_written effects = %d, want 1", label, got)
					}
				}
			}
			writeOrd := func(named tpm2.NamedHandle, data []byte, offset uint16) error {
				_, err := (tpm2.NVWrite{
					AuthHandle: tpm2.TPMRHOwner, NVIndex: named,
					Data: tpm2.TPM2BMaxNVBuffer{Buffer: data}, Offset: offset,
				}).Execute(s.Transport())
				return err
			}

			checkWrite("first ordinary write", tpm2.TPMCCNVWrite, func() error {
				return writeOrd(ord, []byte("abcdefgh"), 0)
			})
			ordName := nvStoreTestNamed(t, s, ordinary)
			checkWrite("overwrite ordinary write", tpm2.TPMCCNVWrite, func() error {
				return writeOrd(ordName, []byte("XY"), 2)
			})
			checkWrite("counter increment", tpm2.TPMCCNVIncrement, func() error {
				_, err := (tpm2.NVIncrement{AuthHandle: tpm2.TPMRHOwner, NVIndex: cnt}).Execute(s.Transport())
				return err
			})
			checkWrite("counter second increment", tpm2.TPMCCNVIncrement, func() error {
				_, err := (tpm2.NVIncrement{AuthHandle: tpm2.TPMRHOwner, NVIndex: cnt}).Execute(s.Transport())
				return err
			})
			checkWrite("set bits", tpm2.TPMCCNVSetBits, func() error {
				if rc, _ := nvSpecialCall(t, s, tpm2.TPMCCNVSetBits, tpm2.TPMRHOwner, bits, nvPutUint64(0x81)); rc != 0 {
					return errors.New("NV_SetBits refused")
				}
				return nil
			})
			checkWrite("extend", tpm2.TPMCCNVExtend, func() error {
				if rc, _ := nvSpecialCall(t, s, tpm2.TPMCCNVExtend, tpm2.TPMRHOwner, extend, nvSpecialTPM2B([]byte("abc"))); rc != 0 {
					return errors.New("NV_Extend refused")
				}
				return nil
			})

			// A range refusal leaves bytes, WRITTEN and observation unchanged.
			nameBefore := append([]byte(nil), nvName(s.device.nv.lookup(ordinary))...)
			if err := writeOrd(ordName, []byte("too-long"), 5); !errors.Is(err, tpm2.TPMRCNVRange) {
				t.Fatalf("failed range write: %v, want TPM_RC_NV_RANGE", err)
			}
			if trace {
				if got := nvStoreTestWrittenEffects(nvStoreTestLast(t, s)); got != 0 {
					t.Fatalf("failed range write recorded %d nv_written effects", got)
				}
			}
			if got := nvName(s.device.nv.lookup(ordinary)); !bytes.Equal(got, nameBefore) {
				t.Fatalf("failed range write changed Name to %x, want %x", got, nameBefore)
			}

			// A locked write is refused before any effect.
			if rc := nvLockCall(t, s, tpm2.TPMCCNVWriteLock, tpm2.TPMRHOwner, locked); rc != 0 {
				t.Fatalf("NV_WriteLock rc=0x%x", rc)
			}
			lockedName := nvStoreTestNamed(t, s, locked)
			if err := writeOrd(lockedName, []byte("x"), 0); !errors.Is(err, tpm2.TPMRCNVLocked) {
				t.Fatalf("locked write: %v, want TPM_RC_NV_LOCKED", err)
			}
			if trace {
				if got := nvStoreTestWrittenEffects(nvStoreTestLast(t, s)); got != 0 {
					t.Fatalf("locked write recorded %d nv_written effects", got)
				}
			}
			if n := s.device.nv.lookup(locked); n.Written || n.Public.Attributes.Written || !bytes.Equal(n.Data, make([]byte, 8)) {
				t.Fatalf("locked write changed index: %+v data=%x", n.Public.Attributes, n.Data)
			}

			// Check the successful write values directly.
			if n := s.device.nv.lookup(ordinary); !bytes.Equal(n.Data, []byte("abXYefgh")) {
				t.Fatalf("ordinary data = %q, want abXYefgh", n.Data)
			}
			if n := s.device.nv.lookup(counter); binary.BigEndian.Uint64(n.Data) != 2 {
				t.Fatalf("counter = %d, want 2", binary.BigEndian.Uint64(n.Data))
			}
			if n := s.device.nv.lookup(bits); binary.BigEndian.Uint64(n.Data) != 0x81 {
				t.Fatalf("bits = %#x, want 0x81", binary.BigEndian.Uint64(n.Data))
			}
			if n := s.device.nv.lookup(extend); len(n.Data) != 32 || !n.Written {
				t.Fatalf("extend data len=%d written=%v", len(n.Data), n.Written)
			}
			_ = bitsNamed
			_ = ext
			_ = lockedNamed
		})
	}
}

func TestNVStoreCounterOverflowAndReopen(t *testing.T) {
	t.Run("overflow", func(t *testing.T) {
		s := nvStoreTestOpen(t, true, "nv-store-overflow", nil)
		const idx = tpm2.TPMHandle(0x01500311)
		defineNVSpecial(t, s, idx, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))

		s.device.nv.counterMax = ^uint64(0)
		if rc, _ := nvSpecialCall(t, s, tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, idx, nil); rc != uint32(tpm2.TPMRCNVRange) {
			t.Fatalf("unwritten exhausted counter rc=0x%x, want TPM_RC_NV_RANGE", rc)
		}
		if got := nvStoreTestWrittenEffects(nvStoreTestLast(t, s)); got != 0 {
			t.Fatalf("refused counter increment recorded %d writes", got)
		}
		n := s.device.nv.lookup(idx)
		if n.Written || n.Public.Attributes.Written || !bytes.Equal(n.Data, make([]byte, 8)) || s.device.nv.counterMax != ^uint64(0) {
			t.Fatalf("refused counter overflow changed state: written=%v/%v data=%x max=%d", n.Written, n.Public.Attributes.Written, n.Data, s.device.nv.counterMax)
		}

		s.device.nv.counterMax = 0
		n.Data = nvPutUint64(^uint64(0))
		n.Written = true
		n.Public.Attributes.Written = true
		nameBefore := append([]byte(nil), nvName(n)...)
		if rc, _ := nvSpecialCall(t, s, tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, idx, nil); rc != uint32(tpm2.TPMRCNVRange) {
			t.Fatalf("written max counter rc=0x%x, want TPM_RC_NV_RANGE", rc)
		}
		if got := nvStoreTestWrittenEffects(nvStoreTestLast(t, s)); got != 0 {
			t.Fatalf("refused written counter recorded %d writes", got)
		}
		if !bytes.Equal(n.Data, nvPutUint64(^uint64(0))) || !bytes.Equal(nvName(n), nameBefore) || s.device.nv.counterMax != 0 {
			t.Fatalf("refused written counter changed state: data=%x max=%d", n.Data, s.device.nv.counterMax)
		}
	})

	t.Run("delete save reopen", func(t *testing.T) {
		s := nvStoreTestOpen(t, false, "nv-store-reopen", nil)
		const first = tpm2.TPMHandle(0x01500321)
		named := defineNVSpecial(t, s, first, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))
		for i := 0; i < 3; i++ {
			if rc, _ := nvSpecialCall(t, s, tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, first, nil); rc != 0 {
				t.Fatalf("increment %d rc=0x%x", i, rc)
			}
		}
		if _, err := (tpm2.NVUndefineSpace{AuthHandle: tpm2.TPMRHOwner, NVIndex: named}).Execute(s.Transport()); err != nil {
			t.Fatalf("NV_UndefineSpace: %v", err)
		}
		img, err := s.State()
		if err != nil {
			t.Fatalf("State: %v", err)
		}

		re := nvStoreTestOpen(t, true, "nv-store-reopen-2", img)
		page, err := re.TraceAfter(0, 0)
		if err != nil {
			t.Fatalf("TraceAfter after reopen: %v", err)
		}
		for _, rec := range page.Records {
			for _, e := range rec.Effects {
				if e.Kind == inspect.EffectNVDefined || e.Kind == inspect.EffectNVWritten || e.Kind == inspect.EffectNVUndefined {
					t.Fatalf("restore produced NV effect %q", e.Kind)
				}
			}
		}

		const fresh = tpm2.TPMHandle(0x01500322)
		defineNVSpecial(t, re, fresh, tpm2.TPMNTCounter, tpm2.TPMAlgSHA256, 8, nvSpecialAttrs(tpm2.TPMNTCounter))
		if rc, _ := nvSpecialCall(t, re, tpm2.TPMCCNVIncrement, tpm2.TPMRHOwner, fresh, nil); rc != 0 {
			t.Fatalf("fresh counter increment rc=0x%x", rc)
		}
		if got := binary.BigEndian.Uint64(re.device.nv.lookup(fresh).Data); got != 4 {
			t.Fatalf("fresh counter = %d, want 4", got)
		}
		if got := nvStoreTestWrittenEffects(nvStoreTestLast(t, re)); got != 1 {
			t.Fatalf("fresh counter recorded %d writes, want 1", got)
		}
	})
}

// An index belongs to the store only until deletion. The counter ceiling outlives it.
func TestNVStoreHistoryWithoutDevice(t *testing.T) {
	store := newNVStore()
	n := &nvArea{Index: 0x01500291, Data: make([]byte, 8), Public: &tpm2.TPMSNVPublic{Attributes: nvSpecialAttrs(tpm2.TPMNTCounter), DataSize: 8}}
	store.define(n)
	store.write(n, 0, nvPutUint64(8))
	store.remove(n.Index)
	if store.count() != 0 || store.counterCount() != 0 || store.counterMax != 8 {
		t.Fatal("deletion changed counter history or retained a definition")
	}
}
