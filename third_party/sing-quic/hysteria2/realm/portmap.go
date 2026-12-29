package realm

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/portmap"
)

type PortMappingOptions struct {
	Timeout          time.Duration
	Lifetime         time.Duration
	Interfaces       func(ctx context.Context) (interfaces []control.Interface, preferred *control.Interface, err error)
	GatewayAddresses func(ctx context.Context, interfaceIndex int) ([]netip.Addr, error)
	BindDialer       func(interfaceName string, interfaceIndex int, local netip.Addr) N.Dialer
}

func (o PortMappingOptions) Start(ctx context.Context, logger logger.Logger, local netip.AddrPort) (*portmap.Client, error) {
	client, _, err := o.start(ctx, logger, local)
	if err != nil {
		return nil, err
	}
	err = client.WaitInitial(ctx)
	if err != nil {
		client.Close()
		return nil, err
	}
	return client, nil
}

func (o PortMappingOptions) route(ctx context.Context, local netip.AddrPort) (portmap.Route, error) {
	if local.Port() == 0 {
		return portmap.Route{}, E.New("invalid internal port")
	}
	var (
		interfaces []control.Interface
		preferred  *control.Interface
		err        error
	)
	if o.Interfaces != nil {
		interfaces, preferred, err = o.Interfaces(ctx)
	} else {
		interfaces, err = control.Interfaces()
	}
	if err != nil {
		return portmap.Route{}, E.Cause(err, "list network interfaces")
	}
	if address := local.Addr().Unmap(); !address.IsUnspecified() {
		var bound []control.Interface
		for _, iif := range interfaces {
			iif.Addresses = common.Filter(iif.Addresses, func(prefix netip.Prefix) bool {
				return prefix.Addr() == address
			})
			if len(iif.Addresses) != 0 {
				bound = append(bound, iif)
			}
		}
		interfaces = bound
	}
	if o.GatewayAddresses == nil {
		o.GatewayAddresses = func(ctx context.Context, index int) ([]netip.Addr, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return control.GatewayAddresses(index), nil
		}
	}
	return portmap.SelectGateway(ctx, interfaces, preferred, local.Port(), o.GatewayAddresses)
}

func (o PortMappingOptions) start(ctx context.Context, logger logger.Logger, local netip.AddrPort) (*portmap.Client, portmap.Route, error) {
	route, err := o.route(ctx, local)
	if err != nil {
		return nil, portmap.Route{}, err
	}
	if err := ctx.Err(); err != nil {
		return nil, route, err
	}
	if o.Lifetime <= 0 {
		o.Lifetime = 10 * time.Minute
	}
	var dialer N.Dialer
	if o.BindDialer != nil {
		dialer = o.BindDialer(route.InterfaceName, route.InterfaceIndex, route.Local.Addr())
	}
	client := portmap.NewClient(portmap.Options{
		Context:     context.WithoutCancel(ctx),
		Logger:      logger,
		Local:       route.Local,
		Gateway:     route.Gateway,
		Dialer:      dialer,
		Multicast:   true,
		Description: "hysteria-realm",
		Timeout:     o.Timeout,
		Lifetime:    o.Lifetime,
	})
	err = client.Start()
	if err != nil {
		return nil, route, err
	}
	return client, route, nil
}
