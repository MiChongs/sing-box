package control

import (
	"net/netip"
	"os"
	"syscall"
	"unsafe"
)

// interfaceAddressTable returns the addresses of every interface, by interface
// index, in the order net.Interface.Addrs lists them.
//
// The kernel has no request for the addresses of one interface that all
// supported versions honor, so net.Interface.Addrs reads them all and keeps
// one interface's. Asking it for each interface in turn takes time and memory
// quadratic in their number, which a router with hundreds of them notices on
// every network change.
func interfaceAddressTable() (map[int][]netip.Prefix, error) {
	table, err := syscall.NetlinkRIB(syscall.RTM_GETADDR, syscall.AF_UNSPEC)
	if err != nil {
		return nil, os.NewSyscallError("netlinkrib", err)
	}
	messages, err := syscall.ParseNetlinkMessage(table)
	if err != nil {
		return nil, os.NewSyscallError("parsenetlinkmessage", err)
	}
	addresses := make(map[int][]netip.Prefix)
	for index := range messages {
		message := &messages[index]
		if message.Header.Type == syscall.NLMSG_DONE {
			break
		}
		if message.Header.Type != syscall.RTM_NEWADDR || len(message.Data) < syscall.SizeofIfAddrmsg {
			continue
		}
		attributes, err := syscall.ParseNetlinkRouteAttr(message)
		if err != nil {
			return nil, os.NewSyscallError("parsenetlinkrouteattr", err)
		}
		header := (*syscall.IfAddrmsg)(unsafe.Pointer(&message.Data[0]))
		if prefix, loaded := interfaceAddressPrefix(header, attributes); loaded {
			addresses[int(header.Index)] = append(addresses[int(header.Index)], prefix)
		}
	}
	return addresses, nil
}

func interfaceAddressPrefix(header *syscall.IfAddrmsg, attributes []syscall.NetlinkRouteAttr) (netip.Prefix, bool) {
	var address, local netip.Addr
	for _, attribute := range attributes {
		switch attribute.Attr.Type {
		case syscall.IFA_ADDRESS:
			address, _ = netip.AddrFromSlice(attribute.Value)
		case syscall.IFA_LOCAL:
			// On a point-to-point interface IFA_ADDRESS is the peer's.
			local, _ = netip.AddrFromSlice(attribute.Value)
		}
	}
	if local.IsValid() {
		address = local
	}
	if !address.IsValid() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(address, int(header.Prefixlen)), true
}
