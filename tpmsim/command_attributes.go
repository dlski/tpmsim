package tpmsim

import (
	"sort"

	"github.com/dlski/tpmsim/tpmsim/internal/wire"
	"github.com/google/go-tpm/tpm2"
)

// commandAttributes runs once at Open. Sort by command index before packing
// flags, since comparing whole TPMA_CC words would put handles before codes.
// The simulator implements standard library commands only (V=0).
func commandAttributes(profile deviceProfile) []uint32 {
	var codes []int
	for code, spec := range commands {
		if spec.enabled(profile) {
			codes = append(codes, int(code))
		}
	}
	sort.Ints(codes)
	list := make([]uint32, 0, len(codes))
	for _, code := range codes {
		spec := commands[tpm2.TPMCC(code)]
		attr := uint32(code) | uint32(spec.handles)<<25
		if spec.writesNV {
			attr |= 1 << 22
		}
		if spec.extensive {
			attr |= 1 << 23
		}
		if spec.flushed {
			attr |= 1 << 24
		}
		if spec.responseHandle {
			attr |= 1 << 28
		}
		list = append(list, attr)
	}
	return list
}

// commandPage returns an inclusive lower bound and the next page of TPMA_CC.
// The whole supported set fits in the 1024-byte capability buffer.
func commandPage(list []uint32, start, count uint32) ([]byte, bool) {
	i := sort.Search(len(list), func(i int) bool { return list[i]&0xffff >= start })
	page := list[i:]
	more := uint32(len(page)) > count
	if more {
		page = page[:count]
	}
	var w wire.Writer
	w.U32(uint32(len(page)))
	for _, attr := range page {
		w.U32(attr)
	}
	return w.Bytes(), more
}

// supportsCommand checks the frozen list, including the profile's exclusions.
func (s *TPM) supportsCommand(code tpm2.TPMCC) bool {
	for _, attr := range s.derived.commandList {
		if tpm2.TPMCC(attr&0xffff) == code {
			return true
		}
	}
	return false
}
