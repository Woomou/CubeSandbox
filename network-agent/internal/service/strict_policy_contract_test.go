package service

import "testing"

func strictPolicyFixture() *CubeNetworkConfig {
	no := false
	host := restrictedToolsHost
	scheme := "https"
	port := uint16(443)
	audit := "none"
	return &CubeNetworkConfig{AllowInternetAccess: &no, Rules: []*EgressRule{
		{Name: "tools-https", Match: &EgressRuleMatch{SNI: &host, Host: &host, Scheme: &scheme, Port: &port}, Action: &EgressRuleAction{Allow: true, Audit: &audit}},
		{Name: "deny-other", Match: &EgressRuleMatch{}, Action: &EgressRuleAction{Allow: false, Audit: &audit}},
	}}
}
func TestStrictPolicyRejectsExpansion(t *testing.T) {
	if err := validateRestrictedHTTPSPolicy(strictPolicyFixture()); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*CubeNetworkConfig){
		"internet":         func(c *CubeNetworkConfig) { *c.AllowInternetAccess = true },
		"ip":               func(c *CubeNetworkConfig) { *c.Rules[0].Match.SNI = "1.1.1.1" },
		"private":          func(c *CubeNetworkConfig) { *c.Rules[0].Match.SNI = "10.0.0.1" },
		"other":            func(c *CubeNetworkConfig) { *c.Rules[0].Match.SNI = "example.com" },
		"wildcard":         func(c *CubeNetworkConfig) { *c.Rules[0].Match.SNI = "*.re8ch.com" },
		"cidr":             func(c *CubeNetworkConfig) { c.AllowOut = []string{"0.0.0.0/0"} },
		"domain-l3-bypass": func(c *CubeNetworkConfig) { c.AllowOut = []string{restrictedToolsHost} },
		"wrong-port":       func(c *CubeNetworkConfig) { *c.Rules[0].Match.Port = 8443 },
		"missing-port":     func(c *CubeNetworkConfig) { c.Rules[0].Match.Port = nil },
		"plaintext":        func(c *CubeNetworkConfig) { *c.Rules[0].Match.Scheme = "http" },
		"missing-deny":     func(c *CubeNetworkConfig) { c.Rules = c.Rules[:1] },
		"payload-audit":    func(c *CubeNetworkConfig) { *c.Rules[0].Action.Audit = "full" },
		"credential-inject": func(c *CubeNetworkConfig) {
			c.Rules[0].Action.Inject = []*EgressRuleInject{{Header: "Authorization", Secret: "synthetic"}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := strictPolicyFixture()
			mutate(cfg)
			if validateRestrictedHTTPSPolicy(cfg) == nil {
				t.Fatal("expanded policy accepted")
			}
		})
	}
}
func TestStrictPolicyFingerprintBindsPort(t *testing.T) {
	cfg := strictPolicyFixture()
	hash := networkPolicyHash(cfg)
	*cfg.Rules[0].Match.Port = 8443
	if hash == networkPolicyHash(cfg) {
		t.Fatal("port not bound to policy hash")
	}
}
