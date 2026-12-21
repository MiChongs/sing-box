//go:build with_ebpf && (linux || android)

package ebpf

import "iter"

// inlineMap is a map that keeps its first entry inline and allocates a Go map
// only for a second one. Nearly every UDP session talks to one destination,
// so its per-destination state then costs no allocation of its own; a Go map
// costs a group of eight slots on its first insert. The zero value is empty
// and ready to use. Like a Go map, it is not safe for concurrent use.
type inlineMap[K comparable, V any] struct {
	firstKey   K
	firstValue V
	hasFirst   bool
	rest       map[K]V
}

func (m *inlineMap[K, V]) get(key K) (V, bool) {
	if m.hasFirst && m.firstKey == key {
		return m.firstValue, true
	}
	value, loaded := m.rest[key]
	return value, loaded
}

func (m *inlineMap[K, V]) set(key K, value V) {
	if m.hasFirst && m.firstKey == key {
		m.firstValue = value
		return
	}
	if _, loaded := m.rest[key]; loaded || m.hasFirst {
		if m.rest == nil {
			m.rest = make(map[K]V)
		}
		m.rest[key] = value
		return
	}
	m.firstKey, m.firstValue, m.hasFirst = key, value, true
}

func (m *inlineMap[K, V]) remove(key K) {
	if m.hasFirst && m.firstKey == key {
		var zeroKey K
		var zeroValue V
		m.firstKey, m.firstValue, m.hasFirst = zeroKey, zeroValue, false
		return
	}
	delete(m.rest, key)
}

func (m *inlineMap[K, V]) len() int {
	if m.hasFirst {
		return len(m.rest) + 1
	}
	return len(m.rest)
}

// all yields every entry. Like ranging over a Go map, the loop body may
// update or remove entries.
func (m *inlineMap[K, V]) all() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		if m.hasFirst && !yield(m.firstKey, m.firstValue) {
			return
		}
		for key, value := range m.rest {
			if !yield(key, value) {
				return
			}
		}
	}
}

func (m *inlineMap[K, V]) clear() {
	*m = inlineMap[K, V]{}
}
