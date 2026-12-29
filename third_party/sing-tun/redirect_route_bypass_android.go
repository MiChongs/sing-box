package tun

import (
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/netlink"
	E "github.com/sagernet/sing/common/exceptions"

	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

func (r *autoRedirect) setupBypassRoute(addresses routeAddresses) {
	if !r.hasAddressFilter() {
		return
	}
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	priority := r.androidVPNServiceRulePriority()
	r.cleanupStaleBypassRouteRules(priority)
	r.bypassRouteTableIndex = chooseRouteTableIndex(r.tunOptions.IPRoute2TableIndex, r.redirectRouteTableIndex, r.tproxyRouteTableIndex)
	r.bypassAddresses = addresses
	err := r.rebuildBypassRouteLocked()
	if err != nil {
		r.cleanupBypassRouteLocked()
		r.logger.Warn("address set destinations keep their pre-match bypass: setup bypass route: ", err)
		return
	}
	r.bypassRouteActive = true
}

func (r *autoRedirect) updateBypassRoute() error {
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	if !r.bypassRouteActive {
		return nil
	}
	return r.rebuildBypassRouteLocked()
}

func (r *autoRedirect) updateBypassRouteAddresses(addresses routeAddresses) error {
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	if !r.bypassRouteActive {
		return nil
	}
	r.bypassAddresses = addresses
	return r.rebuildBypassRouteLocked()
}

func (r *autoRedirect) cleanupBypassRoute() {
	r.bypassRouteAccess.Lock()
	defer r.bypassRouteAccess.Unlock()
	r.bypassRouteActive = false
	r.cleanupBypassRouteLocked()
}

func (r *autoRedirect) cleanupBypassRouteLocked() {
	if r.bypassRouteTableIndex == 0 {
		return
	}
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		ruleList, err := netlink.RuleListFiltered(family, &netlink.Rule{Table: r.bypassRouteTableIndex}, netlink.RT_FILTER_TABLE)
		if err != nil {
			continue
		}
		for index := range ruleList {
			_ = netlink.RuleDel(&ruleList[index])
		}
	}
	flushRouteTable(r.bypassRouteTableIndex)
}

func isManagedBypassRouteRule(rule netlink.Rule) bool {
	if rule.Table <= 255 ||
		rule.Mark != 0 ||
		rule.Mask != -1 ||
		rule.IifName != "" ||
		rule.OifName != "" ||
		rule.Src.IsValid() ||
		rule.Dst.IsValid() ||
		rule.Tos != 0 ||
		rule.TunID != 0 ||
		rule.Goto >= 0 ||
		rule.Flow >= 0 ||
		rule.SuppressIfgroup >= 0 ||
		rule.SuppressPrefixlen >= 0 ||
		rule.IPProto != 0 ||
		rule.Sport != nil ||
		rule.UIDRange != nil {
		return false
	}
	if !rule.Invert {
		return rule.Dport == nil
	}
	return rule.Dport != nil && rule.Dport.Start == 53 && rule.Dport.End == 53
}

func (r *autoRedirect) cleanupStaleBypassRouteRules(basePriority int) {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		allRules, err := netlink.RuleList(family)
		if err != nil {
			continue
		}
		sharedTables := make(map[int]bool)
		var candidates []netlink.Rule
		for index := range allRules {
			rule := allRules[index]
			if rule.Priority >= basePriority && rule.Priority <= basePriority+2 && isManagedBypassRouteRule(rule) {
				candidates = append(candidates, rule)
				continue
			}
			if rule.Table > 0 {
				sharedTables[rule.Table] = true
			}
		}
		deletedTables := make(map[int]bool)
		failedTables := make(map[int]bool)
		for index := range candidates {
			staleRule := candidates[index]
			if sharedTables[staleRule.Table] {
				r.logger.Warn("skip deleting stale bypass rule sharing table with another rule: ", staleRule)
				continue
			}
			staleRule.MarkSet = false
			if delErr := netlink.RuleDel(&staleRule); delErr != nil {
				failedTables[staleRule.Table] = true
				continue
			}
			deletedTables[staleRule.Table] = true
		}
		for table := range deletedTables {
			if !failedTables[table] {
				flushRouteTableFamily(table, family)
			}
		}
	}
}

func (r *autoRedirect) rebuildBypassRouteLocked() error {
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		if family == unix.AF_INET && !r.enableIPv4 || family == unix.AF_INET6 && !r.enableIPv6 {
			continue
		}
		err := r.rebuildBypassRouteFamilyLocked(family)
		if err != nil {
			return err
		}
	}
	return nil
}

func (r *autoRedirect) rebuildBypassRouteFamilyLocked(family int) error {
	tunPrefixes := r.tunOptions.Inet4Address
	include := r.bypassAddresses.include4
	exclude := r.bypassAddresses.exclude4
	if family == unix.AF_INET6 {
		tunPrefixes = r.tunOptions.Inet6Address
		include = r.bypassAddresses.include6
		exclude = r.bypassAddresses.exclude6
	}
	set, err := bypassAddressSet(family, include, exclude, tunPrefixes)
	if err != nil {
		return E.Cause(err, "build bypass address set")
	}
	ruleList, err := netlink.RuleList(family)
	if err != nil {
		return E.Cause(err, "list rules")
	}
	if len(set.Ranges()) == 0 {
		for index := range ruleList {
			if ruleList[index].Table == r.bypassRouteTableIndex {
				_ = netlink.RuleDel(&ruleList[index])
			}
		}
		flushRouteTableFamily(r.bypassRouteTableIndex, family)
		return nil
	}
	sources := r.bypassRouteSources(family, ruleList)
	// netd rebuilds its rules and tables asynchronously after a network
	// change, so an update can observe them half-built; the repopulated
	// tables generate route events that schedule another rebuild.
	if len(sources) == 0 {
		r.logger.Debug("bypass route family ", family, ": no source tables, keeping current routes")
		return nil
	}
	routes, err := buildBypassRoutes(family, set, sources, r.bypassRouteTableIndex)
	if err != nil {
		return E.Cause(err, "build bypass routes")
	}
	if len(routes) == 0 {
		r.logger.Debug("bypass route family ", family, ": no routes built from ", len(sources), " sources, keeping current routes")
		return nil
	}
	changed, err := r.reconcileBypassRoutesLocked(family, routes)
	if err != nil {
		return err
	}
	if changed > 0 {
		r.logger.Debug("bypass route family ", family, ": ", changed, " of ", len(routes), " routes changed, from ", len(sources), " sources")
	}
	return r.reconcileBypassRouteRuleLocked(family, ruleList)
}

func (r *autoRedirect) reconcileBypassRouteRuleLocked(family int, ruleList []netlink.Rule) error {
	rule := r.bypassRouteRule(family)
	var exists bool
	for index := range ruleList {
		currentRule := &ruleList[index]
		if currentRule.Table != r.bypassRouteTableIndex {
			continue
		}
		if !exists && bypassRouteRuleEquals(currentRule, rule) {
			exists = true
			continue
		}
		_ = netlink.RuleDel(currentRule)
	}
	if exists {
		return nil
	}
	err := netlink.RuleAdd(rule)
	if err != nil {
		return E.Cause(err, "add bypass rule")
	}
	if rule.Dport == nil {
		return nil
	}
	// Kernels before 4.17 skip the unknown FRA_DPORT_RANGE attribute but keep
	// the invert flag, leaving a rule that never matches.
	ruleList, err = netlink.RuleListFiltered(family, &netlink.Rule{Table: r.bypassRouteTableIndex}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return E.Cause(err, "list bypass rules")
	}
	var dportDropped bool
	for index := range ruleList {
		currentRule := &ruleList[index]
		if currentRule.Dport != nil {
			continue
		}
		dportDropped = true
		_ = netlink.RuleDel(currentRule)
	}
	if !dportDropped {
		return nil
	}
	r.bypassRouteDportUnsupported = true
	r.logger.Warn("bypass rule: destination port match unsupported by kernel, DNS queries to bypassed addresses skip hijack")
	err = netlink.RuleAdd(r.bypassRouteRule(family))
	if err != nil {
		return E.Cause(err, "add bypass rule")
	}
	return nil
}

func bypassRouteRuleEquals(left *netlink.Rule, right *netlink.Rule) bool {
	if left.Priority != right.Priority || left.Invert != right.Invert {
		return false
	}
	if left.Dport == nil || right.Dport == nil {
		return left.Dport == right.Dport
	}
	return *left.Dport == *right.Dport
}

func (r *autoRedirect) reconcileBypassRoutesLocked(family int, desired []netlink.Route) (int, error) {
	current, err := netlink.RouteListFiltered(family, &netlink.Route{Table: r.bypassRouteTableIndex}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return 0, E.Cause(err, "list bypass routes")
	}
	return reconcileBypassRoutes(family, current, desired, netlink.RouteDel, netlink.RouteReplace)
}

func (r *autoRedirect) bypassRouteRule(family int) *netlink.Rule {
	rule := netlink.NewRule()
	rule.Priority = r.androidVPNServiceRulePriority() + 2
	rule.Family = family
	rule.Table = r.bypassRouteTableIndex
	if !r.bypassRouteDportUnsupported && r.tunOptions.DNSModeOrDefault() == DNSModeHijack {
		dnsAddress := r.tunOptions.Inet4DNSAddress
		if family == unix.AF_INET6 {
			dnsAddress = r.tunOptions.Inet6DNSAddress
		}
		dnsServers, _ := dnsAddress()
		if len(dnsServers) > 0 {
			rule.Invert = true
			rule.Dport = netlink.NewRulePortRange(53, 53)
		}
	}
	return rule
}

func (r *autoRedirect) bypassRouteSources(family int, ruleList []netlink.Rule) []netlink.Route {
	tables := discoverAndroidVPNServiceTables(ruleList, r.tunOptions.Name)
	sourceTables := slices.Concat(tables.localNetwork, tables.physical)
	var specificRoutes []netlink.Route
	var defaultRoutes []netlink.Route
	for _, sourceTable := range sourceTables {
		routes, listErr := netlink.RouteListFiltered(family, &netlink.Route{Table: sourceTable}, netlink.RT_FILTER_TABLE)
		if listErr != nil {
			continue
		}
		for _, route := range routes {
			if route.Type != 0 && route.Type != unix.RTN_UNICAST {
				continue
			}
			if routeDestination(family, route.Dst).Bits() == 0 {
				defaultRoutes = append(defaultRoutes, route)
			} else {
				specificRoutes = append(specificRoutes, route)
			}
		}
	}
	slices.SortStableFunc(specificRoutes, func(left netlink.Route, right netlink.Route) int {
		return routeDestination(family, right.Dst).Bits() - routeDestination(family, left.Dst).Bits()
	})
	return append(specificRoutes, defaultRoutes...)
}

func buildBypassRoutes(family int, set *netipx.IPSet, sources []netlink.Route, tableIndex int) ([]netlink.Route, error) {
	remaining := set
	var routes []netlink.Route
	for _, source := range sources {
		if len(remaining.Ranges()) == 0 {
			break
		}
		destination := routeDestination(family, source.Dst)
		if !destination.IsValid() {
			continue
		}
		part, err := intersectPrefix(remaining, destination)
		if err != nil {
			return nil, err
		}
		if len(part.Ranges()) == 0 {
			continue
		}
		for _, prefix := range part.Prefixes() {
			route := source
			route.Dst = prefixToIPNet(prefix)
			route.Table = tableIndex
			// NetworkStack IpClientLinkObserver imports every kernel and ra
			// route on the interface into LinkProperties regardless of table.
			route.Protocol = unix.RTPROT_STATIC
			routes = append(routes, route)
		}
		var remainingBuilder netipx.IPSetBuilder
		remainingBuilder.AddSet(remaining)
		remainingBuilder.RemoveSet(part)
		remaining, err = remainingBuilder.IPSet()
		if err != nil {
			return nil, err
		}
	}
	return routes, nil
}

func bypassAddressSet(family int, include []netip.Prefix, exclude []netip.Prefix, tunPrefixes []netip.Prefix) (*netipx.IPSet, error) {
	var builder netipx.IPSetBuilder
	if len(include) > 0 {
		builder.AddPrefix(unspecifiedPrefix(family))
		for _, prefix := range include {
			if prefixMatchesFamily(family, prefix) {
				builder.RemovePrefix(prefix)
			}
		}
	}
	for _, prefix := range exclude {
		if prefixMatchesFamily(family, prefix) {
			builder.AddPrefix(prefix)
		}
	}
	for _, prefix := range tunPrefixes {
		builder.RemovePrefix(prefix.Masked())
	}
	return builder.IPSet()
}

func prefixMatchesFamily(family int, prefix netip.Prefix) bool {
	return (family == unix.AF_INET) == prefix.Addr().Is4()
}

func unspecifiedPrefix(family int) netip.Prefix {
	if family == unix.AF_INET {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	}
	return netip.PrefixFrom(netip.IPv6Unspecified(), 0)
}

func intersectPrefix(set *netipx.IPSet, prefix netip.Prefix) (*netipx.IPSet, error) {
	var prefixBuilder netipx.IPSetBuilder
	prefixBuilder.AddPrefix(prefix)
	prefixSet, err := prefixBuilder.IPSet()
	if err != nil {
		return nil, err
	}
	var builder netipx.IPSetBuilder
	builder.AddSet(set)
	builder.Intersect(prefixSet)
	return builder.IPSet()
}

func routeDestination(family int, destination *net.IPNet) netip.Prefix {
	if destination == nil {
		return unspecifiedPrefix(family)
	}
	prefix, valid := netipx.FromStdIPNet(destination)
	if !valid {
		return netip.Prefix{}
	}
	return prefix
}
