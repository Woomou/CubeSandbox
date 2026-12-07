package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/tencentcloud/CubeSandbox/CubeNet/cubevs"
)

const restrictedResolutionTTL = 120 * time.Second

var lookupRestrictedHost = func(ctx context.Context) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", restrictedToolsHost)
}

var lookupRestrictedJMAPHost = func(ctx context.Context) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", restrictedJMAPHost)
}

var lookupRestrictedModelHost = func(ctx context.Context) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, "ip4", restrictedModelHost)
}

type restrictedHostResolution struct {
	ModelIPs   []string  `json:"modelIPs,omitempty"`
	JMAPIPs    []string  `json:"jmapIPs,omitempty"`
	Host       string    `json:"host"`
	PolicyHash string    `json:"policyHash"`
	IPs        []string  `json:"ips"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

func (r *restrictedHostResolution) hash() string {
	if r == nil {
		return ""
	}
	parts := []interface{}{r.Host, r.PolicyHash, r.IPs}
	if len(r.JMAPIPs) > 0 {
		parts = append(parts, restrictedJMAPHost, r.JMAPIPs)
	}
	if len(r.ModelIPs) > 0 {
		parts = append(parts, restrictedModelHost, r.ModelIPs)
	}
	data, _ := json.Marshal(parts)
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
func (r *restrictedHostResolution) valid(policy string) bool {
	if r == nil || r.Host != restrictedToolsHost || r.PolicyHash != policy || !r.ExpiresAt.After(time.Now()) || time.Until(r.ExpiresAt) > restrictedResolutionTTL || len(r.IPs) == 0 || len(r.IPs) > 4 || len(r.JMAPIPs) > 4 || len(r.ModelIPs) > 4 || (len(r.ModelIPs) > 0 && len(r.JMAPIPs) == 0) {
		return false
	}
	for _, ip := range r.addresses() {
		if !cubevs.PublicIPv4(ip) {
			return false
		}
	}
	return true
}
func (r *restrictedHostResolution) validFor(cfg *CubeNetworkConfig) bool {
	return validateRestrictedHTTPSPolicy(cfg) == nil && r.valid(networkPolicyHash(cfg)) && (len(cfg.Rules) >= 3) == (len(r.JMAPIPs) > 0) && (len(cfg.Rules) == 4) == (len(r.ModelIPs) > 0)
}
func (r *restrictedHostResolution) hosts() map[string][]string {
	if r == nil {
		return nil
	}
	out := map[string][]string{restrictedToolsHost: append([]string(nil), r.IPs...)}
	if len(r.JMAPIPs) > 0 {
		out[restrictedJMAPHost] = append([]string(nil), r.JMAPIPs...)
	}
	if len(r.ModelIPs) > 0 {
		out[restrictedModelHost] = append([]string(nil), r.ModelIPs...)
	}
	return out
}
func resolveRestrictedHost(ctx context.Context, policy string, configs ...*CubeNetworkConfig) (*restrictedHostResolution, error) {
	tools, err := resolveRestrictedIPs(ctx, lookupRestrictedHost)
	if err != nil {
		return nil, err
	}
	result := &restrictedHostResolution{Host: restrictedToolsHost, PolicyHash: policy, IPs: tools, ExpiresAt: time.Now().Add(restrictedResolutionTTL)}
	if len(configs) > 0 && len(configs[0].Rules) >= 3 {
		result.JMAPIPs, err = resolveRestrictedIPs(ctx, lookupRestrictedJMAPHost)
		if err != nil {
			return nil, err
		}
	}
	if len(configs) > 0 && len(configs[0].Rules) == 4 {
		result.ModelIPs, err = resolveRestrictedIPs(ctx, lookupRestrictedModelHost)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}
func resolveRestrictedIPs(ctx context.Context, lookup func(context.Context) ([]net.IP, error)) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := lookup(ctx)
	if err != nil {
		return nil, fmt.Errorf("controlled host resolution unavailable")
	}
	if len(ips) == 0 || len(ips) > 4 {
		return nil, fmt.Errorf("controlled host resolution result out of bounds")
	}
	set := map[string]bool{}
	for _, ip := range ips {
		value := ip.String()
		if !cubevs.PublicIPv4(value) {
			return nil, fmt.Errorf("controlled host resolution rejected non-public address")
		}
		set[value] = true
	}
	values := make([]string, 0, len(set))
	for value := range set {
		values = append(values, value)
	}
	sort.Strings(values)
	return values, nil
}
func addResolutionToOptions(opts *cubevs.MVMOptions, cfg *CubeNetworkConfig, r *restrictedHostResolution) {
	if !r.validFor(cfg) {
		return
	}
	opts.ResolvedL7IPs = nil
	set := map[string]bool{}
	for _, ip := range r.addresses() {
		set[ip] = true
	}
	for ip := range set {
		opts.ResolvedL7IPs = append(opts.ResolvedL7IPs, ip)
	}
	sort.Strings(opts.ResolvedL7IPs)
	opts.ResolvedL7TTL = time.Until(r.ExpiresAt)
}

func (r *restrictedHostResolution) addresses() []string {
	out := append([]string(nil), r.IPs...)
	out = append(out, r.JMAPIPs...)
	return append(out, r.ModelIPs...)
}
