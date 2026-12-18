package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/common/ptls"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/spf13/cobra"
)

var (
	toolsCertSNI     string
	toolsCertTimeout time.Duration
	toolsCertMode    string
)

var commandToolsCert = &cobra.Command{
	Use:     "inspect-cert <host[:port]> [sni]",
	Aliases: []string{"fetch-cert"},
	Short:   "Fetch remote TLS/QUIC certificate chain and output DER/PEM sizes and Shannon entropy",
	Args:    cobra.RangeArgs(1, 2),
	Run: func(cmd *cobra.Command, args []string) {
		var sni string
		if len(args) > 1 {
			sni = args[1]
		}
		err := runInspectCert(args[0], sni)
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	commandToolsCert.Flags().StringVarP(&toolsCertSNI, "sni", "s", "", "Server Name Indication (defaults to target host)")
	commandToolsCert.Flags().DurationVar(&toolsCertTimeout, "timeout", 10*time.Second, "Handshake timeout")
	commandToolsCert.Flags().StringVarP(&toolsCertMode, "mode", "m", "tcp", "Transport mode: tcp (TLS) or udp (QUIC)")

	commandTools.AddCommand(commandToolsCert)
}

func runInspectCert(target string, customSNI string) error {
	sni := customSNI
	if sni == "" {
		sni = toolsCertSNI
	}

	ctx, cancel := context.WithTimeout(globalCtx, toolsCertTimeout)
	defer cancel()

	var dialerFn ptls.DialContextFunc
	if commandToolsFlagOutbound != "" {
		instance, err := createPreStartedClient()
		if err != nil {
			return err
		}
		defer instance.Close()
		dialer, err := createDialer(instance, commandToolsFlagOutbound)
		if err != nil {
			return err
		}
		dialerFn = func(ctx context.Context, network, address string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			port, err := strconv.ParseUint(portStr, 10, 16)
			if err != nil {
				return nil, err
			}
			var netType string
			if strings.HasPrefix(network, "udp") {
				netType = N.NetworkUDP
			} else {
				netType = N.NetworkTCP
			}
			conn, err := dialer.DialContext(ctx, netType, M.ParseSocksaddrHostPort(host, uint16(port)))
			if err != nil {
				return nil, E.Cause(err, "dial outbound ", commandToolsFlagOutbound)
			}
			return conn, nil
		}
	} else {
		instance, err := createPreStartedClient()
		if err == nil {
			defer instance.Close()
			dialer, err := createDialer(instance, "")
			if err == nil {
				dialerFn = func(ctx context.Context, network, address string) (net.Conn, error) {
					host, portStr, err := net.SplitHostPort(address)
					if err != nil {
						return nil, err
					}
					port, err := strconv.ParseUint(portStr, 10, 16)
					if err != nil {
						return nil, err
					}
					var netType string
					if strings.HasPrefix(network, "udp") {
						netType = N.NetworkUDP
					} else {
						netType = N.NetworkTCP
					}
					conn, err := dialer.DialContext(ctx, netType, M.ParseSocksaddrHostPort(host, uint16(port)))
					if err == nil && conn != nil {
						return conn, nil
					}
					return (&net.Dialer{Timeout: toolsCertTimeout}).DialContext(ctx, network, address)
				}
			}
		}
	}

	result, err := ptls.InspectCert(ctx, ptls.InspectOptions{
		Target:  target,
		SNI:     sni,
		Mode:    toolsCertMode,
		Timeout: toolsCertTimeout,
		Dialer:  dialerFn,
	})
	if err != nil {
		return err
	}

	// 格式化输出审计报告与 PTLS 配置片段
	var out strings.Builder
	out.WriteString("\n================================================================================\n")
	out.WriteString(fmt.Sprintf(" Target Endpoint:    %s:%d [%s]\n", result.Host, result.Port, strings.ToUpper(result.Mode)))
	out.WriteString(fmt.Sprintf(" Handshake SNI:      %s\n", result.SNI))
	out.WriteString(fmt.Sprintf(" Negotiated Version: %s\n", result.NegotiatedVersion))
	out.WriteString(fmt.Sprintf(" Certificate Chain:  %d certificate(s)\n", len(result.Certificates)))
	out.WriteString("================================================================================\n\n")

	sanStr := "N/A"
	if len(result.DNSNames) > 0 {
		sanStr = strings.Join(result.DNSNames, ", ")
	}

	out.WriteString("[Leaf Certificate (certs[0])]\n")
	out.WriteString(fmt.Sprintf("  CommonName (CN):   %s\n", result.SubjectCN))
	out.WriteString(fmt.Sprintf("  Issuer:            %s\n", result.IssuerCN))
	out.WriteString(fmt.Sprintf("  Public Key:        %s\n", result.KeyTypeStr))
	out.WriteString(fmt.Sprintf("  DNS Names (SAN):   %s\n", sanStr))
	out.WriteString(fmt.Sprintf("  DER Physical Size: %d bytes\n", result.LeafDERSize))
	out.WriteString(fmt.Sprintf("  PEM Encoded Size:  %d bytes\n", result.LeafPEMSize))
	out.WriteString(fmt.Sprintf("  Shannon Entropy:   %.4f bit/byte\n\n", result.LeafEntropy))

	for i := 1; i < len(result.ChainDetails); i++ {
		c := result.ChainDetails[i]
		out.WriteString(fmt.Sprintf("[Certificate [%d]]\n", i))
		out.WriteString(fmt.Sprintf("  CommonName (CN):   %s\n", c.SubjectCN))
		out.WriteString(fmt.Sprintf("  Issuer:            %s\n", c.IssuerCN))
		out.WriteString(fmt.Sprintf("  DER Physical Size: %d bytes\n", c.DERSize))
		out.WriteString(fmt.Sprintf("  PEM Encoded Size:  %d bytes\n", c.PEMSize))
		out.WriteString(fmt.Sprintf("  Shannon Entropy:   %.4f bit/byte\n\n", c.Entropy))
	}

	out.WriteString("[Full Certificate Chain Summary]\n")
	out.WriteString(fmt.Sprintf("  Total DER Size:    %d bytes\n", result.ChainDERSize))
	out.WriteString(fmt.Sprintf("  Total PEM Size:    %d bytes\n", result.ChainPEMSize))
	out.WriteString(fmt.Sprintf("  Combined Entropy:  %.4f bit/byte\n\n", result.ChainEntropy))

	if result.UnsupportedWarning != "" {
		out.WriteString("================================================================================\n")
		out.WriteString("[WARNING: INCOMPATIBLE TARGET CERTIFICATE ALGORITHM]\n")
		out.WriteString("================================================================================\n")
		out.WriteString(fmt.Sprintf("  %s\n", result.UnsupportedWarning))
		out.WriteString("================================================================================\n\n")
	}

	out.WriteString("================================================================================\n")
	out.WriteString("[Recommended PTLS Configuration Snippet]\n")
	out.WriteString("================================================================================\n")
	if result.LeafTypeConfig != "" {
		out.WriteString(fmt.Sprintf("  \"leaf_type\":           \"%s\",\n", result.LeafTypeConfig))
	} else {
		out.WriteString("  // WARNING: Incompatible target algorithm. Please switch to an ECDSA, RSA-2048/4096, or Ed25519 target.\n")
	}
	if len(result.DNSNames) > 0 {
		quotedSANs := make([]string, len(result.DNSNames))
		for idx, san := range result.DNSNames {
			quotedSANs[idx] = fmt.Sprintf("\"%s\"", san)
		}
		out.WriteString(fmt.Sprintf("  \"certificate_domains\": [%s],\n", strings.Join(quotedSANs, ", ")))
	}
	out.WriteString(fmt.Sprintf("  \"leaf_der_size\":       %d,\n", result.LeafDERSize))
	out.WriteString(fmt.Sprintf("  \"chain_der_size\":      %d,\n", result.ChainDERSize))
	out.WriteString(fmt.Sprintf("  \"target_entropy\":      %.2f\n", result.ChainEntropy))
	out.WriteString("================================================================================\n\n")

	_, err = os.Stdout.WriteString(out.String())
	return err
}