package cubevs

import (
	"fmt"
	"net"
	"net/netip"
	"time"
)

// PublicIPv4 excludes special-use destinations even when DNS rebinding returns
// a syntactically valid address. It never turns DNS infrastructure into egress.
func PublicIPv4(value string) bool {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, cidr := range []string{"0.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"} {
		if netip.MustParsePrefix(cidr).Contains(ip) {
			return false
		}
	}
	return true
}

func restrictedResolvedEntries(opts MVMOptions) ([]allowOutPolicyEntry, error) {
	if len(opts.ResolvedL7IPs) == 0 {
		return nil, nil
	}
	if len(opts.ResolvedL7IPs) > 12 || opts.ResolvedL7TTL <= 0 || opts.ResolvedL7TTL > 120*time.Second || opts.AllowInternetAccess == nil || *opts.AllowInternetAccess || opts.AllowOut != nil && len(*opts.AllowOut) != 0 || !qualifiedRestrictedHosts(opts.L7AllowOut) {
		return nil, fmt.Errorf("unqualified restricted host resolution")
	}
	now, err := currentNS()
	if err != nil {
		return nil, err
	}
	result := make([]allowOutPolicyEntry, 0, len(opts.ResolvedL7IPs))
	for _, ip := range opts.ResolvedL7IPs {
		if !PublicIPv4(ip) {
			return nil, fmt.Errorf("restricted host resolved to non-public address")
		}
		entries, err := buildAllowOutPolicyEntries(nil, []string{net.ParseIP(ip).String()})
		if err != nil {
			return nil, err
		}
		entry := entries[0]
		entry.expiresAtNS = now + uint64(opts.ResolvedL7TTL)
		result = append(result, entry)
	}
	return result, nil
}

func qualifiedRestrictedHosts(hosts *[]string) bool {
	if hosts == nil || (len(*hosts) < 1 || len(*hosts) > 3) {
		return false
	}
	seen := map[string]bool{}
	for _, host := range *hosts {
		if (host != "tools.service.re8ch.com" && host != "id.re8ch.com" && host != "litellm.service.re8ch.com") || seen[host] {
			return false
		}
		seen[host] = true
	}
	return seen["tools.service.re8ch.com"] && (!seen["litellm.service.re8ch.com"] || seen["id.re8ch.com"])
}
