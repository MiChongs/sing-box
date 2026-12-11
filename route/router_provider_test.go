package route

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"

	"github.com/stretchr/testify/require"
)

type providerTestRule struct {
	adapter.Rule
	action adapter.RuleAction
}

func (r providerTestRule) Action() adapter.RuleAction { return r.action }

type providerTestOutboundManager struct {
	adapter.OutboundManager
	tags map[string]bool
}

func (m providerTestOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	return nil, m.tags[tag]
}

type providerTestProvider struct {
	adapter.Provider
	providerType string
	tag          string
}

func (p providerTestProvider) Type() string { return p.providerType }
func (p providerTestProvider) Tag() string  { return p.tag }

type providerTestProviderManager struct {
	adapter.ProviderManager
	providers []adapter.Provider
}

func (m providerTestProviderManager) Providers() []adapter.Provider { return m.providers }

func newProviderTestRouter(outbound string, outbounds map[string]bool) *Router {
	return &Router{
		rules:    []adapter.Rule{providerTestRule{action: &R.RuleActionRoute{Outbound: outbound}}},
		outbound: providerTestOutboundManager{tags: outbounds},
		provider: providerTestProviderManager{providers: []adapter.Provider{
			providerTestProvider{providerType: C.ProviderTypeRemote, tag: "sub/eu"},
			providerTestProvider{providerType: C.ProviderTypeInline, tag: "inline"},
		}},
	}
}

func TestRouterDefersProviderMembers(t *testing.T) {
	router := newProviderTestRouter("sub/eu/node", nil)
	require.NoError(t, router.ValidateRuleActions())
	require.ErrorContains(t, router.ValidateDeferredRuleActions(), "outbound not found: sub/eu/node")

	router = newProviderTestRouter("sub/eu/node", map[string]bool{"sub/eu/node": true})
	require.NoError(t, router.ValidateRuleActions())
	require.NoError(t, router.ValidateDeferredRuleActions())
}

// Inline members exist once the provider is created, and a tag outside every
// provider never will.
func TestRouterRejectsMissingOutboundsEarly(t *testing.T) {
	for _, tag := range []string{"inline/node", "sub/eu/", "missing"} {
		require.ErrorContains(t, newProviderTestRouter(tag, nil).ValidateRuleActions(), "outbound not found: "+tag)
	}
}

func TestReferenceManagerTracksProviderMembers(t *testing.T) {
	manager := &ReferenceManager{domainResolvers: make(map[domainResolverKey][]string)}
	options := &option.DirectOutboundOptions{}
	options.DomainResolver = &option.DomainResolveOptions{Server: "sub-dns"}
	manager.UpdateDomainResolvers("sub/node", false, options)
	require.Equal(t, []string{"sub-dns"}, manager.domainResolvers[domainResolverKey{tag: "sub/node"}])
	manager.RemoveDomainResolvers("sub/node", false)
	require.NotContains(t, manager.domainResolvers, domainResolverKey{tag: "sub/node"})
}
