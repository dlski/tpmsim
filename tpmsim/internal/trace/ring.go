// Package trace stores a bounded history for one simulator instance.
// The device lock serializes access, including reservation through commit.
package trace

// Ring uses one-based cursors. The zero value disables tracing.
// T must be a value whose copy is independent of subsequent slot reuse.
type Ring[T any] struct {
	slots    []T
	head     int
	retained int
	latest   uint64
}

// New allocates space for capacity records once at device open.
func New[T any](capacity int) Ring[T] { return Ring[T]{slots: make([]T, capacity)} }

func (r *Ring[T]) Enabled() bool  { return len(r.slots) > 0 }
func (r *Ring[T]) Capacity() int  { return len(r.slots) }
func (r *Ring[T]) Retained() int  { return r.retained }
func (r *Ring[T]) Latest() uint64 { return r.latest }

func (r *Ring[T]) Oldest() uint64 {
	if r.retained == 0 {
		return 0
	}
	return r.latest - uint64(r.retained) + 1
}

// Reserve returns the slot the caller will overwrite in full. An enabled
// ring must be committed before it is read again or another slot is reserved.
func (r *Ring[T]) Reserve() *T { return &r.slots[r.head] }

// Commit advances the history and returns the completed record's cursor.
func (r *Ring[T]) Commit() uint64 {
	r.latest++
	r.retained = min(r.retained+1, len(r.slots))
	r.head = (r.head + 1) % len(r.slots)
	return r.latest
}

// After copies records newer than cursor and counts requested records that
// were overwritten. A nonpositive limit returns all available records.
func (r *Ring[T]) After(cursor uint64, limit int) (records []T, missed uint64) {
	if r.retained == 0 || cursor >= r.latest {
		return nil, 0
	}
	first := cursor + 1
	if first < r.Oldest() {
		missed = r.Oldest() - first
		first = r.Oldest()
	}
	count := int(r.latest - first + 1)
	if limit > 0 {
		count = min(count, limit)
	}
	start := (r.head + len(r.slots) - r.retained + int(first-r.Oldest())) % len(r.slots)
	records = make([]T, count)
	n := copy(records, r.slots[start:])
	copy(records[n:], r.slots[:count-n])
	return records, missed
}
