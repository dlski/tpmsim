package trace

import (
	"slices"
	"testing"
)

func TestHistoryAcrossWraps(t *testing.T) {
	var disabled Ring[int]
	if disabled.Enabled() || disabled.Oldest() != 0 {
		t.Fatal("zero ring is enabled")
	}
	for _, size := range []int{1, 2, 7} {
		r := New[int](size)
		if r.Latest() != 0 || r.Oldest() != 0 || r.Retained() != 0 {
			t.Fatal("new ring has history")
		}
		var saved []int
		for i := 1; i <= size*4; i++ {
			*r.Reserve() = i
			if r.Commit() != uint64(i) {
				t.Fatal("cursor did not advance once")
			}
			if i == size {
				saved, _ = r.After(0, 0)
			}
			for cursor := 0; cursor <= i+1; cursor++ {
				for _, limit := range []int{-1, 0, 1, size + 1} {
					got, missed := r.After(uint64(cursor), limit)
					dropped := max(0, i-size-cursor)
					var want []int
					for j := cursor + dropped + 1; j <= i && (limit <= 0 || len(want) < limit); j++ {
						want = append(want, j)
					}
					if missed != uint64(dropped) || !slices.Equal(got, want) {
						t.Fatalf("capacity=%d latest=%d after=%d limit=%d got %v missed %d, want %v missed %d", size, i, cursor, limit, got, missed, want, dropped)
					}
				}
			}
		}
		for i, v := range saved {
			if v != i+1 {
				t.Fatal("earlier page changed after wrap")
			}
		}
	}
}
