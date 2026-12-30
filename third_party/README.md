# Forked Go dependencies

The root module and the integration tests in `test/` use the same local replacements.
The table records the source revisions used to combine the networking APIs required
by sing-box v1.15.0-beta.7 with the changes carried by this branch. Each directory
retains its upstream module path and license.

| Module | SagerNet revision | Fork and revision |
| --- | --- | --- |
| [sing](https://github.com/SagerNet/sing) | d56611d3a94d82fc838de8057c63672384ca636d | [MiChongs/sing](https://github.com/MiChongs/sing) e1f5b755d6b2ce69a4e3ad2c0408726c24daa0fc |
| [sing-tun](https://github.com/SagerNet/sing-tun) | a487cbded42ec0502cd0ae0e85676d5b78f70d09 | [reF1nd/sing-tun](https://github.com/reF1nd/sing-tun) 34907ec3832c5080d720fb29b6f7d6d160d6359e |
| [quic-go](https://github.com/SagerNet/quic-go) | 80da2e178c54bc3ec65196f008ad7c0536605d98 | [MiChongs/quic-go](https://github.com/MiChongs/quic-go) 81312d1c3b4f3c599105ee96cc8aca39a45fdd1b |
| [sing-quic](https://github.com/SagerNet/sing-quic) | c0505a53b2234a8182c021fc2eabd1bc445e64f4 | [MiChongs/sing-quic](https://github.com/MiChongs/sing-quic) c78c5794c157dbd8cf1ad6d4ee27dbbba2027013 |

## Updating the snapshots

1. Merge each fork's changes into the matching SagerNet revision. When histories
   have been rewritten, use the equivalent baseline for the three-way merge.
   For this release the explicit bases were `302c492` for sing-tun and `5d93195`
   for sing-quic. The reF1nd sing-tun series carries the Android, TCP NAT,
   redirect and ICMP changes from MiChongs/sing-tun `4e7edcc20cc5` on the newer API.
   Apply the outbound-only stack change from reF1nd/sing-tun
   [6aa30750120b](https://github.com/reF1nd/sing-tun/commit/6aa30750120b2dc814b9b90958c6f8b809a995d8)
   separately, retaining the beta.7 port reservation support. Mixed WireGuard peers
   use this stack for destinations outside their primary routes. Preserve the
   local Go TCP header bounds check and its regression tests. ACK processing
   must parse only the options bounded by the original validated data offset.
2. Keep the upstream module files. For sing, retain the fork's bulk interface
   address lookup in `common/control/bind_finder_default.go` when adapting it
   to the new interface finder. Keep domain replies as Socksaddr in the
   bidirectional NAT wrapper when a group exposes only net.PacketConn.
   Preserve the QUIC transport and congestion
   control changes in both QUIC modules. In quic-go/http3 keep the
   `Settings.SupportsExtendedConnect` check at both request entry points.
   Only WARP's `cf-connect-ip` can use the HTTP Datagram setting in place of
   the Extended CONNECT setting.
3. Copy the production Go and assembly sources, module files, notices and
   licenses. Exclude upstream test fixtures, tests and CI files. Keep the three Wintun
   DLLs from the pinned sing-tun revision with their [license](sing-tun/internal/wintun/LICENSE.txt).
   Windows packaging uses `go run ./cmd/internal/stage_wintun <goarch> <directory>`.
4. Update both module manifests and run the root tests, protocol integration
   tests and target builds. A version bump in `go.mod` alone will still use
   these local sources until the corresponding replacement is removed.
