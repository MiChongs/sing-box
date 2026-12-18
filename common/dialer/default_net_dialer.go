package dialer

import (
	"net"
	"net/netip"

	N "github.com/sagernet/sing/common/network"
)

// NetDialer returns a copy of the configured net.Dialer for destination's
// family, for callers that dial sockets themselves (EasyTier binding a local
// address).
func (d *DefaultDialer) NetDialer(destination netip.Addr) net.Dialer {
	dialer, err := d.dialerFor(N.NetworkTCP, destination.Is6())
	if err != nil {
		return d.dialer.Dialer
	}
	return dialer.Dialer
}
