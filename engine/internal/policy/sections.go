package policy

// Mã section theo config/sections.v1.json; hai khoá RULESET_RUNTIME_* là khoá logic do adapter điền (spec mục 8).
const (
	SecRulesetIP     = "RULESET_RUNTIME_ip"
	SecRulesetIP6    = "RULESET_RUNTIME_ip6"
	SecRoutes        = "ROUTES"
	SecListen        = "LISTENING_SOCKETS"
	SecInterfaces    = "NET_INTERFACES"
	SecCompleteness  = "IPTABLES_COMPLETENESS"
	SecPersistentIPT = "PERSISTENT_IPTABLES"
	SecPersistentNFT = "PERSISTENT_NFT"
	SecPolicyRouting = "POLICY_ROUTING"
)

// RulesetSection trả khoá section ruleset runtime của family ("ip" hoặc "ip6").
func RulesetSection(family string) string {
	if family == "ip6" {
		return SecRulesetIP6
	}
	return SecRulesetIP
}
