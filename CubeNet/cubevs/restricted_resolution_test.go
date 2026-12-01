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
