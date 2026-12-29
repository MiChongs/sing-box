package qtls

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"net"
	"net/http"
	"syscall"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"
)

type QUICOptions struct {
	DisableGSO              bool
	IdleTimeout             time.Duration
	KeepAlivePeriod         time.Duration
	StreamReceiveWindow     uint64
	ConnectionReceiveWindow uint64
	MaxConcurrentStreams    int
	InitialPacketSize       int
	DisablePathMTUDiscovery bool
}

type Config interface {
	Dial(ctx context.Context, conn net.Conn, config *quic.Config, codec quic.PacketCodec) (*quic.Conn, error)
	DialEarly(ctx context.Context, conn net.Conn, config *quic.Config, codec quic.PacketCodec) (*quic.Conn, error)
	CreateTransport(conn net.Conn, quicConnPtr **quic.Conn, quicConfig *quic.Config, codec quic.PacketCodec) http.RoundTripper
	CreatePacketTransport(conn net.PacketConn, remoteAddr net.Addr, quicConnPtr **quic.Conn, quicConfig *quic.Config, codec quic.PacketCodec) http.RoundTripper
}

type ListenOptions struct {
	DisableVersionNegotiationPackets bool
	StatelessReset                   bool
	PacketCodec                      quic.PacketCodec
	PacketInterceptor                func(b []byte, addr net.Addr, info quic.PacketInfo) bool
	Transport                        **quic.Transport
}

type ServerConfig interface {
	Listen(conn net.PacketConn, config *quic.Config, options ListenOptions) (Listener, error)
	ListenEarly(conn net.PacketConn, config *quic.Config, options ListenOptions) (EarlyListener, error)
	ConfigureHTTP3()
}

type Listener interface {
	Accept(ctx context.Context) (*quic.Conn, error)
	Close() error
	Addr() net.Addr
}

type EarlyListener interface {
	Accept(ctx context.Context) (*quic.Conn, error)
	Close() error
	Addr() net.Addr
}

func ApplyQUICOptions(quicConfig *quic.Config, options QUICOptions) {
	quicConfig.DisableGSO = quicConfig.DisableGSO || options.DisableGSO
	if options.StreamReceiveWindow != 0 {
		quicConfig.InitialStreamReceiveWindow = options.StreamReceiveWindow
		quicConfig.MaxStreamReceiveWindow = options.StreamReceiveWindow
	}
	if options.ConnectionReceiveWindow != 0 {
		quicConfig.InitialConnectionReceiveWindow = options.ConnectionReceiveWindow
		quicConfig.MaxConnectionReceiveWindow = options.ConnectionReceiveWindow
	}
	if options.MaxConcurrentStreams > 0 {
		quicConfig.MaxIncomingStreams = int64(options.MaxConcurrentStreams)
	}
	if options.KeepAlivePeriod > 0 {
		quicConfig.KeepAlivePeriod = options.KeepAlivePeriod
	}
	if options.IdleTimeout > 0 {
		quicConfig.MaxIdleTimeout = options.IdleTimeout
	}
	if options.InitialPacketSize > 0 {
		quicConfig.InitialPacketSize = uint16(options.InitialPacketSize)
	}
	if options.DisablePathMTUDiscovery {
		quicConfig.DisablePathMTUDiscovery = true
	}
}

func SetDesiredBufferSizes(conn any) {
	socket, isSyscallConn := common.Cast[syscall.Conn](conn)
	if !isSyscallConn {
		return
	}
	rawConn, err := socket.SyscallConn()
	if err != nil {
		return
	}
	quic.SetDesiredBufferSizes(rawConn)
}

var (
	_ quic.IOActivityConn = (*syscallConn)(nil)
	_ quic.IOActivityConn = (*syscallPacketConn)(nil)
)

type syscallConn struct {
	net.Conn
	rawConn syscall.RawConn
	onRead  func(size int)
	onWrite func(size int)
}

func (c *syscallConn) SyscallConn() (syscall.RawConn, error) {
	return c.rawConn, nil
}

func (c *syscallConn) IOActivityFuncs() (onRead func(size int), onWrite func(size int)) {
	return c.onRead, c.onWrite
}

func (c *syscallConn) Upstream() any {
	return c.Conn
}

func (c *syscallConn) ReaderReplaceable() bool {
	return true
}

func (c *syscallConn) WriterReplaceable() bool {
	return true
}

type nonSyscallConn struct {
	net.Conn
}

func (c nonSyscallConn) Upstream() any {
	return c.Conn
}

type syscallPacketConn struct {
	net.PacketConn
	rawConn syscall.RawConn
	onRead  func(size int)
	onWrite func(size int)
}

func (c *syscallPacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.rawConn, nil
}

func (c *syscallPacketConn) IOActivityFuncs() (onRead func(size int), onWrite func(size int)) {
	return c.onRead, c.onWrite
}

func (c *syscallPacketConn) Upstream() any {
	return c.PacketConn
}

func (c *syscallPacketConn) ReaderReplaceable() bool {
	return true
}

func (c *syscallPacketConn) WriterReplaceable() bool {
	return true
}

type nonSyscallPacketConn struct {
	net.PacketConn
}

func (c nonSyscallPacketConn) Upstream() any {
	return c.PacketConn
}

func withSyscallConn(conn net.Conn) net.Conn {
	reader, readCounters := N.UnwrapCountReader(conn, nil)
	socket, isSyscallConn := reader.(syscall.Conn)
	if !isSyscallConn {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return nonSyscallConn{Conn: conn}
		}
		return conn
	}
	writer, writeCounters := N.UnwrapCountWriter(conn, nil)
	if any(writer) != any(reader) {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return nonSyscallConn{Conn: conn}
		}
		return conn
	}
	rawConn, err := socket.SyscallConn()
	if err != nil {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return nonSyscallConn{Conn: conn}
		}
		return conn
	}
	if len(readCounters) == 0 && len(writeCounters) == 0 {
		if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
			return conn
		}
	}
	return &syscallConn{
		Conn:    conn,
		rawConn: rawConn,
		onRead:  activityFunc(readCounters),
		onWrite: activityFunc(writeCounters),
	}
}

func withSyscallPacketConn(conn net.PacketConn) net.PacketConn {
	if packetConn, isPacketConn := conn.(N.PacketConn); isPacketConn {
		reader, readCounters := N.UnwrapCountPacketReader(packetConn, nil)
		socket, isSyscallConn := reader.(syscall.Conn)
		if !isSyscallConn {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return nonSyscallPacketConn{PacketConn: conn}
			}
			return conn
		}
		writer, writeCounters := N.UnwrapCountPacketWriter(packetConn, nil)
		if any(writer) != any(reader) {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return nonSyscallPacketConn{PacketConn: conn}
			}
			return conn
		}
		rawConn, err := socket.SyscallConn()
		if err != nil {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return nonSyscallPacketConn{PacketConn: conn}
			}
			return conn
		}
		if len(readCounters) == 0 && len(writeCounters) == 0 {
			if _, implementsSyscall := conn.(syscall.Conn); implementsSyscall {
				return conn
			}
		}
		return &syscallPacketConn{
			PacketConn: conn,
			rawConn:    rawConn,
			onRead:     activityFunc(readCounters),
			onWrite:    activityFunc(writeCounters),
		}
	}
	socket, isSyscallConn := conn.(syscall.Conn)
	if !isSyscallConn {
		return conn
	}
	if _, err := socket.SyscallConn(); err != nil {
		return nonSyscallPacketConn{PacketConn: conn}
	}
	return conn
}

func activityFunc(counters []N.CountFunc) func(size int) {
	if len(counters) == 0 {
		return nil
	}
	return func(size int) {
		for _, counter := range counters {
			counter(int64(size))
		}
	}
}

func quicConfigWithHandshakeTimeout(quicConfig *quic.Config, handshakeTimeout time.Duration) *quic.Config {
	if handshakeTimeout <= 0 {
		return quicConfig
	}
	if quicConfig == nil {
		return &quic.Config{HandshakeIdleTimeout: handshakeTimeout}
	}
	if quicConfig.HandshakeIdleTimeout != 0 {
		return quicConfig
	}
	quicConfig.HandshakeIdleTimeout = handshakeTimeout
	return quicConfig
}

func DialTransport(ctx context.Context, conn net.PacketConn, remoteAddr net.Addr, tlsConfig *tls.Config, quicConfig *quic.Config, codec quic.PacketCodec, early bool) (*quic.Conn, error) {
	transport := &quic.Transport{
		Conn:        conn,
		PacketCodec: codec,
	}
	transport.SetSingleUse(true)
	if quicConfig != nil && quicConfig.ChromeParrot {
		transport.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
	}
	var (
		quicConn *quic.Conn
		err      error
	)
	if early {
		quicConn, err = transport.DialEarly(ctx, remoteAddr, tlsConfig, quicConfig)
	} else {
		quicConn, err = transport.Dial(ctx, remoteAddr, tlsConfig, quicConfig)
	}
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	return quicConn, nil
}

func Dial(ctx context.Context, conn net.Conn, config aTLS.Config, quicConfig *quic.Config, codec quic.PacketCodec) (*quic.Conn, error) {
	quicConfig = ConfigWithGSO(quicConfig, conn)
	conn = withSyscallConn(conn)
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		quicConn, err := quicTLSConfig.Dial(ctx, conn, quicConfig, codec)
		return quicConn, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	quicConn, err := DialTransport(ctx, quic.WrapConnected(conn), conn.RemoteAddr(), tlsConfig, quicConfig, codec, false)
	return quicConn, WrapError(err)
}

func DialEarly(ctx context.Context, conn net.Conn, config aTLS.Config, quicConfig *quic.Config, codec quic.PacketCodec) (*quic.Conn, error) {
	quicConfig = ConfigWithGSO(quicConfig, conn)
	conn = withSyscallConn(conn)
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		quicConn, err := quicTLSConfig.DialEarly(ctx, conn, quicConfig, codec)
		return quicConn, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	quicConn, err := DialTransport(ctx, quic.WrapConnected(conn), conn.RemoteAddr(), tlsConfig, quicConfig, codec, true)
	return quicConn, WrapError(err)
}

func CreateTransport(conn net.Conn, quicConnPtr **quic.Conn, config aTLS.Config, quicConfig *quic.Config, codec quic.PacketCodec) (http.RoundTripper, error) {
	quicConfig = ConfigWithGSO(quicConfig, conn)
	conn = withSyscallConn(conn)
	handshakeTimeout := config.HandshakeTimeout()
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, handshakeTimeout)
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		return quicTLSConfig.CreateTransport(conn, quicConnPtr, quicConfig, codec), nil
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	var serverName string
	if tlsConfig != nil {
		serverName = tlsConfig.ServerName
	}
	packetConn := quic.WrapConnected(conn)
	return &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig:      quicConfig,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			tlsCfg.ServerName = serverName
			cfg = quicConfigWithHandshakeTimeout(cfg, handshakeTimeout)
			quicConn, err := DialTransport(ctx, packetConn, conn.RemoteAddr(), tlsCfg, cfg, codec, true)
			if err != nil {
				return nil, WrapError(err)
			}
			*quicConnPtr = quicConn
			return quicConn, nil
		},
	}, nil
}

func CreatePacketTransport(conn net.PacketConn, remoteAddr net.Addr, quicConnPtr **quic.Conn, config aTLS.Config, quicConfig *quic.Config, codec quic.PacketCodec) (http.RoundTripper, error) {
	quicConfig = ConfigWithGSO(quicConfig, conn)
	conn = withSyscallPacketConn(conn)
	handshakeTimeout := config.HandshakeTimeout()
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, handshakeTimeout)
	if quicTLSConfig, isQUICConfig := config.(Config); isQUICConfig {
		return quicTLSConfig.CreatePacketTransport(conn, remoteAddr, quicConnPtr, quicConfig, codec), nil
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	var serverName string
	if tlsConfig != nil {
		serverName = tlsConfig.ServerName
	}
	return &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig:      quicConfig,
		Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
			tlsCfg.ServerName = serverName
			cfg = quicConfigWithHandshakeTimeout(cfg, handshakeTimeout)
			quicConn, err := DialTransport(ctx, conn, remoteAddr, tlsCfg, cfg, codec, true)
			if err != nil {
				return nil, WrapError(err)
			}
			*quicConnPtr = quicConn
			return quicConn, nil
		},
	}, nil
}

func newServerTransport(conn net.PacketConn, options ListenOptions) (*quic.Transport, error) {
	transport := &quic.Transport{
		Conn:                             conn,
		DisableVersionNegotiationPackets: options.DisableVersionNegotiationPackets,
		PacketCodec:                      options.PacketCodec,
		PacketInterceptor:                options.PacketInterceptor,
	}
	transport.SetSingleUse(true)
	if options.StatelessReset {
		transport.StatelessResetKey = new(quic.StatelessResetKey)
		_, err := rand.Read(transport.StatelessResetKey[:])
		if err != nil {
			return nil, err
		}
	}
	return transport, nil
}

func Listen(conn net.PacketConn, config aTLS.ServerConfig, quicConfig *quic.Config, options ListenOptions) (Listener, error) {
	quicConfig = ConfigWithGSO(quicConfig, conn)
	conn = withSyscallPacketConn(conn)
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(ServerConfig); isQUICConfig {
		listener, err := quicTLSConfig.Listen(conn, quicConfig, options)
		return listener, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	transport, err := newServerTransport(conn, options)
	if err != nil {
		return nil, err
	}
	listener, err := transport.Listen(tlsConfig, quicConfig)
	if err != nil {
		return nil, WrapError(err)
	}
	if options.Transport != nil {
		*options.Transport = transport
	}
	return listener, nil
}

func ListenEarly(conn net.PacketConn, config aTLS.ServerConfig, quicConfig *quic.Config, options ListenOptions) (EarlyListener, error) {
	quicConfig = ConfigWithGSO(quicConfig, conn)
	conn = withSyscallPacketConn(conn)
	quicConfig = quicConfigWithHandshakeTimeout(quicConfig, config.HandshakeTimeout())
	if quicTLSConfig, isQUICConfig := config.(ServerConfig); isQUICConfig {
		listener, err := quicTLSConfig.ListenEarly(conn, quicConfig, options)
		return listener, WrapError(err)
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return nil, err
	}
	transport, err := newServerTransport(conn, options)
	if err != nil {
		return nil, err
	}
	listener, err := transport.ListenEarly(tlsConfig, quicConfig)
	if err != nil {
		return nil, WrapError(err)
	}
	if options.Transport != nil {
		*options.Transport = transport
	}
	return listener, nil
}

func ConfigureHTTP3(config aTLS.ServerConfig) error {
	if len(config.NextProtos()) == 0 {
		config.SetNextProtos([]string{http3.NextProtoH3})
	}
	if quicTLSConfig, isQUICConfig := config.(ServerConfig); isQUICConfig {
		quicTLSConfig.ConfigureHTTP3()
		return nil
	}
	tlsConfig, err := config.STDConfig()
	if err != nil {
		return err
	}
	http3.ConfigureTLSConfig(tlsConfig)
	return nil
}

type keepSessionKey struct{}

func ContextWithKeepSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*keepSessionKey)(nil), true)
}

func KeepSessionFromContext(ctx context.Context) bool {
	keep, _ := ctx.Value((*keepSessionKey)(nil)).(bool)
	return keep
}

// ConfigWithGSO applies a connection or dialer's GSO restriction without
// mutating a configuration that may be shared by other connections.
func ConfigWithGSO(config *quic.Config, conn any) *quic.Config {
	if !N.IsGSODisabled(conn) || config != nil && config.DisableGSO {
		return config
	}
	if config == nil {
		config = &quic.Config{}
	} else {
		config = config.Clone()
	}
	config.DisableGSO = true
	return config
}
