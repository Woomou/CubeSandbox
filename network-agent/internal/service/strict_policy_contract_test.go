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

func strictJMAPPolicyFixture() *CubeNetworkConfig {
	cfg := strictPolicyFixture()
	extra := cloneCubeNetworkConfig(cfg).Rules[0]
	extra.Name = "jmap-https"
	host := restrictedJMAPHost
	extra.Match.SNI = &host
	extra.Match.Host = &host
	cfg.Rules = []*EgressRule{cfg.Rules[0], extra, cfg.Rules[1]}
	return cfg
}
func TestStrictJMAPPolicyOnlyAddsExactHTTPSHost(t *testing.T) {
	if err := validateRestrictedHTTPSPolicy(strictJMAPPolicyFixture()); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"mail.re8ch.com", "example.com", "*.re8ch.com", "id.re8ch.com.evil.test", "evil.id.re8ch.com", "10.0.0.1", "198.20.153.89", "id.re8ch.com:443"} {
		cfg := strictJMAPPolicyFixture()
		cfg.Rules[1].Match.SNI = &host
		cfg.Rules[1].Match.Host = &host
		if validateRestrictedHTTPSPolicy(cfg) == nil {
			t.Fatal("expanded JMAP host accepted", host)
		}
	}
	for _, port := range []uint16{25, 80, 465, 587, 993, 8443} {
		cfg := strictJMAPPolicyFixture()
		cfg.Rules[1].Match.Port = &port
		if validateRestrictedHTTPSPolicy(cfg) == nil {
			t.Fatal("non-HTTPS JMAP port accepted", port)
		}
	}
	cfg := strictJMAPPolicyFixture()
	cfg.Rules[1].Match.Host = cfg.Rules[0].Match.Host
	if validateRestrictedHTTPSPolicy(cfg) == nil {
		t.Fatal("mismatched SNI/Host accepted")
	}
	cfg = strictJMAPPolicyFixture()
	cfg.Rules[2].Action.Allow = true
	if validateRestrictedHTTPSPolicy(cfg) == nil {
		t.Fatal("catch-all allow accepted")
	}
}

func strictModelPolicyFixture() *CubeNetworkConfig {
	cfg := strictJMAPPolicyFixture()
	extra := cloneCubeNetworkConfig(cfg).Rules[0]
	extra.Name = "model-https"
	host := restrictedModelHost
	extra.Match.SNI = &host
	extra.Match.Host = &host
	cfg.Rules = append(cfg.Rules[:2], extra, cfg.Rules[2])
	return cfg
}
func TestStrictModelPolicyAddsOnlySelectedModelHTTPS(t *testing.T) {
	if err := validateRestrictedHTTPSPolicy(strictModelPolicyFixture()); err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"api.openai.com", "*.service.re8ch.com", "litellm.service.re8ch.com.evil.test", "id.re8ch.com", "10.0.0.1"} {
		cfg := strictModelPolicyFixture()
		cfg.Rules[2].Match.SNI = &host
		cfg.Rules[2].Match.Host = &host
		if validateRestrictedHTTPSPolicy(cfg) == nil {
			t.Fatal("unselected model host accepted", host)
		}
	}
	for _, port := range []uint16{53, 80, 8443} {
		cfg := strictModelPolicyFixture()
		cfg.Rules[2].Match.Port = &port
		if validateRestrictedHTTPSPolicy(cfg) == nil {
			t.Fatal("model non443 accepted")
		}
	}
	cfg := strictModelPolicyFixture()
	cfg.Rules[3].Action.Allow = true
	if validateRestrictedHTTPSPolicy(cfg) == nil {
		t.Fatal("model policy became internet access")
	}
}
