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

type restrictedHostResolution struct {
	Host       string    `json:"host"`
	PolicyHash string    `json:"policyHash"`
	IPs        []string  `json:"ips"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

func (r *restrictedHostResolution) hash() string {
	if r == nil {
		return ""
	}
	data, _ := json.Marshal([]interface{}{r.Host, r.PolicyHash, r.IPs})
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
func (r *restrictedHostResolution) valid(policy string) bool {
	if r == nil || r.Host != restrictedToolsHost || r.PolicyHash != policy || !r.ExpiresAt.After(time.Now()) || time.Until(r.ExpiresAt) > restrictedResolutionTTL || len(r.IPs) == 0 || len(r.IPs) > 4 {
		return false
	}
	for _, ip := range r.IPs {
		if !cubevs.PublicIPv4(ip) {
			return false
		}
	}
	return true
}
func resolveRestrictedHost(ctx context.Context, policy string) (*restrictedHostResolution, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := lookupRestrictedHost(ctx)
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
	return &restrictedHostResolution{Host: restrictedToolsHost, PolicyHash: policy, IPs: values, ExpiresAt: time.Now().Add(restrictedResolutionTTL)}, nil
}
func addResolutionToOptions(opts *cubevs.MVMOptions, cfg *CubeNetworkConfig, r *restrictedHostResolution) {
	if validateRestrictedHTTPSPolicy(cfg) != nil || !r.valid(networkPolicyHash(cfg)) {
		return
	}
	opts.ResolvedL7IPs = append([]string(nil), r.IPs...)
	opts.ResolvedL7TTL = time.Until(r.ExpiresAt)
}
