package mieru

import (
	"io"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	mierumodel "github.com/enfein/mieru/v3/apis/model"
	mierutp "github.com/enfein/mieru/v3/apis/trafficpattern"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	mierulog "github.com/enfein/mieru/v3/pkg/log"
)

// mieru logs through a process-wide logger that writes to stderr. It is
// redirected once to the logger of the newest mieru inbound or outbound, so
// its messages follow the sing-box log level and output.
var (
	logRedirect   sync.Once
	currentLogger atomic.Pointer[log.ContextLogger]
)

func redirectLog(logger log.ContextLogger) {
	currentLogger.Store(&logger)
	logRedirect.Do(func() {
		mierulog.SetOutput(io.Discard)
		mierulog.SetCallback(func(message mierulog.LogMessage) {
			loggerPtr := currentLogger.Load()
			if loggerPtr == nil {
				return
			}
			logger := *loggerPtr
			text := strings.TrimSpace(message.Message)
			switch strings.ToLower(message.Level) {
			case "panic", "fatal", "error":
				logger.Error("mieru: ", text)
			case "warn", "warning":
				logger.Warn("mieru: ", text)
			case "info":
				logger.Debug("mieru: ", text)
			default:
				logger.Trace("mieru: ", text)
			}
		})
	})
}

func parseTransport(transport string) (mierupb.TransportProtocol, error) {
	switch strings.ToUpper(transport) {
	case "", "TCP":
		return mierupb.TransportProtocol_TCP, nil
	case "UDP":
		return mierupb.TransportProtocol_UDP, nil
	default:
		return 0, E.New("unknown transport: ", transport, ", expected TCP or UDP")
	}
}

// parseEnum accepts both the protobuf name (MULTIPLEXING_LOW) and the short
// form (low).
func parseEnum(value string, prefix string, values map[string]int32) (int32, bool) {
	name := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(value), "-", "_"))
	if !strings.HasPrefix(name, prefix) {
		name = prefix + name
	}
	number, loaded := values[name]
	return number, loaded
}

func parseMultiplexing(value string) (*mierupb.MultiplexingConfig, error) {
	if value == "" {
		return nil, nil
	}
	level, loaded := parseEnum(value, "MULTIPLEXING_", mierupb.MultiplexingLevel_value)
	if !loaded {
		return nil, E.New("unknown multiplexing level: ", value)
	}
	return &mierupb.MultiplexingConfig{Level: mierupb.MultiplexingLevel(level).Enum()}, nil
}

func parseHandshakeMode(value string) (*mierupb.HandshakeMode, error) {
	if value == "" {
		return nil, nil
	}
	mode, loaded := parseEnum(value, "HANDSHAKE_", mierupb.HandshakeMode_value)
	if !loaded {
		return nil, E.New("unknown handshake mode: ", value)
	}
	return mierupb.HandshakeMode(mode).Enum(), nil
}

func parseTrafficPattern(value string) (*mierupb.TrafficPattern, error) {
	if value == "" {
		return nil, nil
	}
	pattern, err := mierutp.Decode(value)
	if err != nil {
		return nil, E.Cause(err, "decode traffic pattern")
	}
	err = mierutp.Validate(pattern)
	if err != nil {
		return nil, E.Cause(err, "invalid traffic pattern")
	}
	return pattern, nil
}

func validatePortRange(portRange string) error {
	beginText, endText, found := strings.Cut(strings.TrimSpace(portRange), "-")
	if !found {
		return E.New("invalid port range: ", portRange, ", expected begin-end")
	}
	begin, err := strconv.ParseUint(strings.TrimSpace(beginText), 10, 16)
	if err != nil || begin == 0 {
		return E.New("invalid begin port in range: ", portRange)
	}
	end, err := strconv.ParseUint(strings.TrimSpace(endText), 10, 16)
	if err != nil || end == 0 {
		return E.New("invalid end port in range: ", portRange)
	}
	if begin > end {
		return E.New("begin port is greater than end port in range: ", portRange)
	}
	return nil
}

func normalizePortRange(portRange string) string {
	beginText, endText, _ := strings.Cut(strings.TrimSpace(portRange), "-")
	return strings.TrimSpace(beginText) + "-" + strings.TrimSpace(endText)
}

func toNetAddrSpec(destination M.Socksaddr, network string) mierumodel.NetAddrSpec {
	var spec mierumodel.NetAddrSpec
	spec.Net = network
	if destination.IsFqdn() {
		spec.FQDN = destination.Fqdn
	} else {
		spec.IP = destination.Addr.AsSlice()
	}
	spec.Port = int(destination.Port)
	return spec
}

func fromAddrSpec(addr mierumodel.AddrSpec) M.Socksaddr {
	if addr.FQDN != "" {
		return M.Socksaddr{Fqdn: addr.FQDN, Port: uint16(addr.Port)}
	}
	ip, _ := netip.AddrFromSlice(addr.IP)
	return M.Socksaddr{Addr: ip.Unmap(), Port: uint16(addr.Port)}
}
