//go:build !linux

package control

import (
	"net/netip"
)

// interfaceAddressTable reports no table, so that each interface is asked for
// its own addresses.
func interfaceAddressTable() (map[int][]netip.Prefix, error) {
	return nil, nil
}
