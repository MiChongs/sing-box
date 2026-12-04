package rule

import (
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
)

var _ RuleItem = (*RuleSetItem)(nil)

type RuleSetItem struct {
	router            adapter.Router
	tagList           []string
	setList           []adapter.RuleSet
	ipCidrMatchSource bool
	ipCidrAcceptEmpty bool
	closed            bool
}

func NewRuleSetItem(router adapter.Router, tagList []string, ipCIDRMatchSource bool, ipCidrAcceptEmpty bool) *RuleSetItem {
	return &RuleSetItem{
		router:            router,
		tagList:           tagList,
		ipCidrMatchSource: ipCIDRMatchSource,
		ipCidrAcceptEmpty: ipCidrAcceptEmpty,
	}
}

func (r *RuleSetItem) Start() error {
	_ = r.Close()
	setList := make([]adapter.RuleSet, 0, len(r.tagList))
	for _, tag := range r.tagList {
		ruleSet, loaded := r.router.RuleSet(tag)
		if !loaded {
			return E.New("rule-set not found: ", tag)
		}
		setList = append(setList, ruleSet)
	}
	for _, ruleSet := range setList {
		ruleSet.IncRef()
	}
	r.setList = setList
	r.closed = false
	return nil
}

func (r *RuleSetItem) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	for _, ruleSet := range r.setList {
		ruleSet.DecRef()
	}
	return nil
}

func (r *RuleSetItem) Match(metadata *adapter.InboundContext) bool {
	snapshot := snapshotRuleMatch(metadata)
	for _, ruleSet := range r.setList {
		r.prepareNestedMatch(metadata)
		if ruleSet.Match(metadata) {
			snapshot.restore(metadata)
			return true
		}
	}
	snapshot.restore(metadata)
	return false
}

func (r *RuleSetItem) matchWithOuterGroups(metadata *adapter.InboundContext, outerGroups ruleGroupMatch) bool {
	outerDone := outerGroups.done()
	var (
		matched        bool
		deferredGroups uint8
	)
	snapshot := snapshotRuleMatch(metadata)
	for _, ruleSet := range r.setList {
		r.prepareNestedMatch(metadata)
		var rule adapter.HeadlessRule = ruleSet
		if provider, isProvider := ruleSet.(ruleSetContentProvider); isProvider {
			content := provider.loadContent()
			branch := content.mergeableRule()
			if branch != nil {
				branchGroups, branchMatched := branch.evaluateForMerge(metadata)
				if branchMatched {
					merged := outerGroups.mergeWith(branchGroups)
					if merged.done() {
						branchDeferredGroups := metadata.DeferredIPCIDRMatchGroups &^ uint8(merged.satisfied)
						if branchDeferredGroups == 0 {
							snapshot.restore(metadata)
							metadata.DeferredIPCIDRMatchGroups &^= uint8(merged.satisfied)
							return true
						}
						matched = true
						deferredGroups |= branchDeferredGroups
					}
				}
				continue
			}
			rule = content
		}
		if outerDone && rule.Match(metadata) {
			if metadata.DeferredIPCIDRMatchGroups == 0 {
				snapshot.restore(metadata)
				return true
			}
			matched = true
			deferredGroups |= metadata.DeferredIPCIDRMatchGroups
		}
	}
	snapshot.restore(metadata)
	if matched {
		metadata.DeferredIPCIDRMatchGroups |= deferredGroups
	}
	return matched
}

func (r *RuleSetItem) prepareNestedMatch(metadata *adapter.InboundContext) {
	metadata.ResetRuleMatchCache()
	metadata.IPCIDRMatchSource = r.ipCidrMatchSource
	metadata.IPCIDRAcceptEmpty = r.ipCidrAcceptEmpty
}

type ruleSetContentProvider interface {
	loadContent() *ruleSetContent
}

type ruleSetContent struct {
	rules    []adapter.HeadlessRule
	metadata adapter.RuleSetMetadata

	// 二进制规则集计数要展开压缩结构，故只在首次查询时计算并缓存。
	countOnce sync.Once
	ruleCount uint64
	behavior  string
}

func (c *ruleSetContent) countRules() {
	c.countOnce.Do(func() {
		var ruleCount uint64
		for _, rule := range c.rules {
			ruleCount += rule.RuleCount()
		}
		c.ruleCount = ruleCount
		c.behavior = ruleSetBehavior(c.rules)
	})
}

func (c *ruleSetContent) Behavior() string {
	c.countRules()
	return c.behavior
}

// withoutRules 返回只保留元数据与计数的副本，用于释放未被引用规则集的规则。
func (c *ruleSetContent) withoutRules() *ruleSetContent {
	c.countRules()
	released := &ruleSetContent{
		metadata:  c.metadata,
		ruleCount: c.ruleCount,
		behavior:  c.behavior,
	}
	released.countOnce.Do(func() {})
	return released
}

func (c *ruleSetContent) mergeableRule() *DefaultHeadlessRule {
	if len(c.rules) != 1 {
		return nil
	}
	rule, isDefault := c.rules[0].(*DefaultHeadlessRule)
	if !isDefault || rule.invert || rule.ruleSetItem != nil {
		return nil
	}
	return rule
}

func (c *ruleSetContent) Match(metadata *adapter.InboundContext) bool {
	var (
		matched        bool
		deferredGroups uint8
	)
	snapshot := snapshotRuleMatch(metadata)
	for _, rule := range c.rules {
		metadata.ResetRuleMatchCache()
		if rule.Match(metadata) {
			if metadata.DeferredIPCIDRMatchGroups == 0 {
				snapshot.restore(metadata)
				return true
			}
			matched = true
			deferredGroups |= metadata.DeferredIPCIDRMatchGroups
		}
	}
	snapshot.restore(metadata)
	if matched {
		metadata.DeferredIPCIDRMatchGroups |= deferredGroups
	}
	return matched
}

func (c *ruleSetContent) RuleCount() uint64 {
	c.countRules()
	return c.ruleCount
}

func (c *ruleSetContent) String() string {
	return strings.Join(F.MapToString(c.rules), " ")
}

func (r *RuleSetItem) ContainsDestinationIPCIDRRule() bool {
	if r.ipCidrMatchSource {
		return false
	}
	return common.Any(r.setList, func(ruleSet adapter.RuleSet) bool {
		return ruleSet.Metadata().ContainsIPCIDRRule
	})
}

func (r *RuleSetItem) String() string {
	if len(r.tagList) == 1 {
		return F.ToString("rule_set=", r.tagList[0])
	} else {
		return F.ToString("rule_set=[", strings.Join(r.tagList, " "), "]")
	}
}
