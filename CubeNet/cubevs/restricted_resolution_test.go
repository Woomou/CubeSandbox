package cubevs

import (
	"testing"
	"time"
)

func TestRestrictedResolvedL7EntriesHaveTTLAndNoOrdinaryIPAllow(t *testing.T) {
	no := false
	domains := []string{"tools.service.re8ch.com"}
	opts := MVMOptions{AllowInternetAccess: &no, L7AllowOut: &domains, ResolvedL7IPs: []string{"198.20.153.89", "1.1.1.1"}, ResolvedL7TTL: time.Minute}
	plan, err := buildNetPolicyPlan(opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.allowOutEntries) != 2 {
		t.Fatal("resolved entries missing")
	}
	for _, entry := range plan.allowOutEntries {
		if entry.flags != netPolicyFlagL7Required || entry.expiresAtNS == 0 {
			t.Fatal("resolution became permanent or bypassed L7")
		}
	}
	for _, mutation := range []string{"private", "otherhost", "noTTL", "longTTL", "internet", "ordinaryAllow"} {
		t.Run(mutation, func(t *testing.T) {
			bad := opts
			switch mutation {
			case "private":
				bad.ResolvedL7IPs = []string{"10.0.0.1"}
			case "otherhost":
				other := []string{"example.com"}
				bad.L7AllowOut = &other
			case "noTTL":
				bad.ResolvedL7TTL = 0
			case "longTTL":
				bad.ResolvedL7TTL = 121 * time.Second
			case "internet":
				yes := true
				bad.AllowInternetAccess = &yes
			case "ordinaryAllow":
				extra := []string{"10.0.0.1"}
				bad.AllowOut = &extra
			}
			if _, err := buildNetPolicyPlan(bad); err == nil {
				t.Fatal("unqualified resolution accepted")
			}
		})
	}
}

func TestJMAPResolvedAddressesRemainL7Only(t *testing.T) {
	no := false
	hosts := []string{"tools.service.re8ch.com", "id.re8ch.com"}
	opts := MVMOptions{AllowInternetAccess: &no, L7AllowOut: &hosts, ResolvedL7IPs: []string{"1.1.1.1", "8.8.8.8"}, ResolvedL7TTL: time.Minute}
	plan, err := buildNetPolicyPlan(opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range plan.allowOutEntries {
		if entry.flags != netPolicyFlagL7Required || entry.expiresAtNS == 0 {
			t.Fatal("JMAP became ordinary IP allowance")
		}
	}
	for _, bad := range [][]string{{"id.re8ch.com"}, {"tools.service.re8ch.com", "mail.re8ch.com"}, {"tools.service.re8ch.com", "*.re8ch.com"}, {"tools.service.re8ch.com", "id.re8ch.com", "example.com"}, {"tools.service.re8ch.com", "tools.service.re8ch.com"}} {
		opts.L7AllowOut = &bad
		if _, err := buildNetPolicyPlan(opts); err == nil {
			t.Fatal("unqualified host set accepted", bad)
		}
	}
}

func TestSelectedModelHostsKeepBoundedL7AndTTL(t *testing.T) {
	no := false
	hosts := []string{"tools.service.re8ch.com", "id.re8ch.com", "litellm.service.re8ch.com"}
	opts := MVMOptions{AllowInternetAccess: &no, L7AllowOut: &hosts, ResolvedL7IPs: []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"}, ResolvedL7TTL: time.Minute}
	plan, e := buildNetPolicyPlan(opts)
	if e != nil {
		t.Fatal(e)
	}
	for _, entry := range plan.allowOutEntries {
		if entry.flags != netPolicyFlagL7Required || entry.expiresAtNS == 0 {
			t.Fatal("model became ordinary/permanent permission")
		}
	}
	for _, bad := range [][]string{{"tools.service.re8ch.com", "litellm.service.re8ch.com"}, {"tools.service.re8ch.com", "id.re8ch.com", "api.openai.com"}, {"tools.service.re8ch.com", "id.re8ch.com", "*.service.re8ch.com"}} {
		opts.L7AllowOut = &bad
		if _, e = buildNetPolicyPlan(opts); e == nil {
			t.Fatal("unreviewed model host set accepted")
		}
	}
}
