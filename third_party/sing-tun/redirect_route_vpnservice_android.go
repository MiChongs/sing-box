package tun

import (
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

func (r *autoRedirect) discoverAndroidVPNServiceRules() ([]*netlink.Rule, error) {
	tunLink, err := netlink.LinkByName(r.tunOptions.Name)
	if err != nil {
		return nil, E.Cause(err, "find tun interface")
	}
	vpnTable := tunLink.Attrs().Index + androidRouteTableOffsetFromIndex
	var (
		rules    []*netlink.Rule
		ruleList []netlink.Rule
	)
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		familyName := "ipv4"
		if family == unix.AF_INET6 {
			if !r.enableIPv6 {
				continue
			}
			familyName = "ipv6"
		} else if !r.enableIPv4 {
			continue
		}
		ruleList, err = netlink.RuleList(family)
		if err != nil {
			return nil, E.Cause(err, "list ", familyName, " rules")
		}
		tables := discoverAndroidVPNServiceTables(ruleList, r.tunOptions.Name)
		r.logger.Debug(familyName, " vpn service rules: vpn table ", vpnTable, ", default network tables ", strings.Join(common.Map(tables.physical, strconv.Itoa), " "), ", local network tables ", strings.Join(common.Map(tables.localNetwork, strconv.Itoa), " "))
		rules = append(rules, r.androidVPNServiceFamilyRules(family, vpnTable, tables)...)
	}
	return rules, nil
}

func androidVPNServiceRuleEquals(left *netlink.Rule, right *netlink.Rule) bool {
	return left.Family == right.Family &&
		left.Priority == right.Priority &&
		left.Mark == right.Mark &&
		left.Mask == right.Mask &&
		left.IifName == right.IifName &&
		left.Table == right.Table
}

const (
	legacyAndroidInputMark  = 0x04000000
	legacyAndroidOutputMark = 0x08000000
	legacyAndroidTProxyMark = 0x0c000000

	legacyAndroidV1ResetMark = 0x10000000
	legacyAndroidV1MarkMask  = legacyAndroidInputMark | legacyAndroidOutputMark | legacyAndroidV1ResetMark

	legacyAndroidV2ResetMark = 0x00800000
	legacyAndroidV2MarkMask  = legacyAndroidInputMark | legacyAndroidOutputMark | legacyAndroidV2ResetMark | legacyAndroidTProxyMark
)

func isManagedAndroidVPNServiceRule(family int, priority int, rulePriority int, physicalOutputPriority int, legacyLocalPriority int, inputMark uint32, outputMark uint32, resetMark uint32, currentMask int, baseMask int, tproxyMask int, rule netlink.Rule) bool {
	if !isPlainLookupRule(rule) {
		return false
	}
	if rule.Mask != currentMask && rule.Mask != baseMask && rule.Mask != tproxyMask {
		return false
	}
	if priority == rulePriority {
		if rule.IifName == "" && (rule.Mark == inputMark || rule.Mark == resetMark) {
			return true
		}
		return family == unix.AF_INET && rule.IifName == "lo" && rule.Mark == outputMark
	}
	return (priority == physicalOutputPriority || (legacyLocalPriority > 0 && priority == legacyLocalPriority)) &&
		family == unix.AF_INET &&
		rule.IifName == "lo" &&
		rule.Mark == outputMark
}

func isLegacyAndroidVPNServiceRule(family int, priority int, rulePriority int, legacyLocalPriority int, rule netlink.Rule) bool {
	if !isPlainLookupRule(rule) {
		return false
	}
	isV1 := rule.Mask == legacyAndroidV1MarkMask
	isV2 := rule.Mask == legacyAndroidV2MarkMask
	if !isV1 && !isV2 {
		return false
	}
	if priority == rulePriority {
		if rule.IifName == "" {
			if rule.Mark == legacyAndroidInputMark {
				return true
			}
			if (isV1 && rule.Mark == legacyAndroidV1ResetMark) || (isV2 && rule.Mark == legacyAndroidV2ResetMark) {
				return true
			}
		}
		return family == unix.AF_INET && rule.IifName == "lo" && rule.Mark == legacyAndroidOutputMark
	}
	return legacyLocalPriority > 0 && priority == legacyLocalPriority &&
		family == unix.AF_INET &&
		rule.IifName == "lo" &&
		rule.Mark == legacyAndroidOutputMark
}

var errAndroidVPNServiceRuleShadowed = errors.New("vpn service rule shadowed by earlier rule")

func (r *autoRedirect) deleteAndroidVPNServiceRuleSafe(rule *netlink.Rule) error {
	existingRules, err := netlink.RuleListFiltered(rule.Family, &netlink.Rule{Priority: rule.Priority}, netlink.RT_FILTER_PRIORITY)
	if err != nil {
		return err
	}
	for _, existing := range existingRules {
		if isPlainLookupRule(existing) && androidVPNServiceRuleEquals(&existing, rule) {
			return netlink.RuleDel(rule)
		}
		if ruleDelMatches(rule, existing) {
			r.logger.Warn("skip deleting vpn service rule shadowed by earlier rule: ", rule)
			return errAndroidVPNServiceRuleShadowed
		}
	}
	return unix.ENOENT
}

func (r *autoRedirect) setupAndroidVPNServiceRules() error {
	r.androidVPNServiceRuleAccess.Lock()
	defer r.androidVPNServiceRuleAccess.Unlock()
	inputMark := r.tunOptions.AutoRedirectInputMark
	outputMark := r.tunOptions.AutoRedirectOutputMark
	resetMark := r.tunOptions.AutoRedirectResetMark
	_, baseMask, tproxyMask := r.androidTProxyMarkAndMask()
	currentMaskInt := int(int32(r.androidMarkMask))
	baseMaskInt := int(int32(baseMask))
	tproxyMaskInt := int(int32(tproxyMask))
	rulePriority := r.androidVPNServiceRulePriority()
	physicalOutputPriority := r.androidVPNServicePhysicalOutputRulePriority()
	legacyLocalPriority := r.androidVPNServiceLegacyLocalRulePriority()
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		for _, priority := range r.androidVPNServiceCleanupPriorities() {
			staleRules, err := netlink.RuleListFiltered(family, &netlink.Rule{Priority: priority}, netlink.RT_FILTER_PRIORITY)
			if err != nil {
				continue
			}
			var keptRules []netlink.Rule
			for _, staleRule := range staleRules {
				if !isManagedAndroidVPNServiceRule(family, priority, rulePriority, physicalOutputPriority, legacyLocalPriority, inputMark, outputMark, resetMark, currentMaskInt, baseMaskInt, tproxyMaskInt, staleRule) &&
					!isLegacyAndroidVPNServiceRule(family, priority, rulePriority, legacyLocalPriority, staleRule) {
					keptRules = append(keptRules, staleRule)
					continue
				}
				deleteRule := netlink.NewRule()
				deleteRule.Family = family
				deleteRule.Priority = priority
				deleteRule.Mark = staleRule.Mark
				deleteRule.MarkSet = true
				deleteRule.Mask = staleRule.Mask
				deleteRule.IifName = staleRule.IifName
				deleteRule.Table = staleRule.Table
				if slices.ContainsFunc(keptRules, func(existing netlink.Rule) bool {
					return ruleDelMatches(deleteRule, existing)
				}) {
					r.logger.Warn("skip deleting stale vpn service rule shadowed by earlier rule: ", staleRule)
					keptRules = append(keptRules, staleRule)
					continue
				}
				if delErr := netlink.RuleDel(deleteRule); delErr != nil {
					keptRules = append(keptRules, staleRule)
				}
			}
		}
	}
	rules, err := r.discoverAndroidVPNServiceRules()
	if err != nil {
		return err
	}
	r.androidVPNServiceRulesActive = true
	for _, rule := range rules {
		err = netlink.RuleAdd(rule)
		if err != nil && !E.IsMulti(err, unix.EEXIST, os.ErrExist) {
			return E.Cause(err, "add rule ", rule)
		}
		r.androidVPNServiceRules = append(r.androidVPNServiceRules, rule)
	}
	return E.Errors(r.removeAndroidIngressDiscardRulesLocked(), r.clearAndroidUIDOwnerInterfaceRulesLocked())
}

func (r *autoRedirect) updateAndroidVPNServiceRules() error {
	r.androidVPNServiceRuleAccess.Lock()
	defer r.androidVPNServiceRuleAccess.Unlock()
	if !r.androidVPNServiceRulesActive {
		return nil
	}
	rules, err := r.discoverAndroidVPNServiceRules()
	if err != nil {
		var linkNotFound netlink.LinkNotFoundError
		if errors.As(err, &linkNotFound) {
			return nil
		}
		return err
	}
	var currentRules []netlink.Rule
	for _, priority := range r.androidVPNServiceRulePriorities() {
		priorityRules, listErr := netlink.RuleListFiltered(netlink.FAMILY_ALL, &netlink.Rule{Priority: priority}, netlink.RT_FILTER_PRIORITY)
		if listErr != nil {
			return E.Cause(listErr, "list current vpn service rules")
		}
		currentRules = append(currentRules, priorityRules...)
	}
	var errorList []error
	var installedRules []*netlink.Rule
	for _, installedRule := range r.androidVPNServiceRules {
		if slices.ContainsFunc(rules, func(it *netlink.Rule) bool {
			return androidVPNServiceRuleEquals(it, installedRule)
		}) {
			continue
		}
		deleteErr := r.deleteAndroidVPNServiceRuleSafe(installedRule)
		if errors.Is(deleteErr, errAndroidVPNServiceRuleShadowed) {
			installedRules = append(installedRules, installedRule)
			continue
		}
		if deleteErr != nil && !E.IsMulti(deleteErr, unix.ENOENT, os.ErrNotExist) {
			errorList = append(errorList, E.Cause(deleteErr, "delete rule ", installedRule))
			installedRules = append(installedRules, installedRule)
		}
	}
	for _, rule := range rules {
		if slices.ContainsFunc(currentRules, func(it netlink.Rule) bool {
			return isPlainLookupRule(it) && androidVPNServiceRuleEquals(&it, rule)
		}) {
			installedRules = append(installedRules, rule)
			continue
		}
		addErr := netlink.RuleAdd(rule)
		if addErr != nil && !E.IsMulti(addErr, unix.EEXIST, os.ErrExist) {
			errorList = append(errorList, E.Cause(addErr, "add rule ", rule))
			continue
		}
		installedRules = append(installedRules, rule)
	}
	r.androidVPNServiceRules = installedRules
	errorList = append(errorList, r.removeAndroidIngressDiscardRulesLocked(), r.clearAndroidUIDOwnerInterfaceRulesLocked())
	return E.Errors(errorList...)
}

func (r *autoRedirect) cleanupAndroidVPNServiceRules() {
	r.androidVPNServiceRuleAccess.Lock()
	defer r.androidVPNServiceRuleAccess.Unlock()
	r.androidVPNServiceRulesActive = false
	r.restoreAndroidIngressDiscardRulesLocked()
	r.restoreAndroidUIDOwnerInterfaceRulesLocked()
	for _, rule := range r.androidVPNServiceRules {
		_ = r.deleteAndroidVPNServiceRuleSafe(rule)
	}
	r.androidVPNServiceRules = nil
}
