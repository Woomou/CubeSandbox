package service

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/tencentcloud/CubeSandbox/CubeNet/cubevs"
)

func TestControlledResolutionRejectsEmptyPrivateRebindingAndOversized(t *testing.T) {
	for _, ips := range [][]string{nil, {"10.0.0.1"}, {"127.0.0.1"}, {"169.254.169.254"}, {"100.64.1.1"}, {"198.20.153.89", "192.168.1.1"}, {"::1"}, {"192.0.2.1"}, {"1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5"}} {
		t.Run("invalid", func(t *testing.T) {
			old := lookupRestrictedHost
			defer func() { lookupRestrictedHost = old }()
			lookupRestrictedHost = func(context.Context) ([]net.IP, error) {
				var result []net.IP
				for _, value := range ips {
					result = append(result, net.ParseIP(value))
				}
				return result, nil
			}
			if _, err := resolveRestrictedHost(context.Background(), "policy"); err == nil {
				t.Fatal("unsafe DNS result accepted")
			}
		})
	}
}
func TestControlledResolutionCanonicalMultipleAddressesAndTTL(t *testing.T) {
	old := lookupRestrictedHost
	defer func() { lookupRestrictedHost = old }()
	lookupRestrictedHost = func(context.Context) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("1.1.1.1"), net.ParseIP("8.8.8.8")}, nil
	}
	r, err := resolveRestrictedHost(context.Background(), "policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.IPs) != 2 || r.IPs[0] != "1.1.1.1" || r.Host != restrictedToolsHost || !r.valid("policy") || r.valid("other") || time.Until(r.ExpiresAt) > 120*time.Second {
		t.Fatal("invalid canonical resolution")
	}
	cfg := strictPolicyFixture()
	r.PolicyHash = networkPolicyHash(cfg)
	opts := cubeVSTapRegistration(cfg)
	addResolutionToOptions(&opts, cfg, r)
	if len(opts.ResolvedL7IPs) != 2 || opts.AllowOut != nil || opts.ResolvedL7TTL <= 0 {
		t.Fatal("resolution entered ordinary allowOut")
	}
	r.ExpiresAt = time.Now().Add(-time.Second)
	opts = cubeVSTapRegistration(cfg)
	addResolutionToOptions(&opts, cfg, r)
	if len(opts.ResolvedL7IPs) != 0 {
		t.Fatal("expired DNS extended")
	}
}
func TestControlledResolutionPlanRejectsChangedDNSAndRefreshDropsOldIPs(t *testing.T) {
	s, req, _, calls := strictRuntimeFixture(t)
	req.DryRun = true
	plan, err := s.ReconcileNetwork(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	lookupRestrictedHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil }
	req.DryRun = false
	req.ExpectedResolutionHash = plan.ResolutionHash
	if _, err := s.ReconcileNetwork(context.Background(), req); err == nil || *calls != 0 {
		t.Fatal("DNS changed under approved plan")
	}
	req.DryRun = true
	plan, err = s.ReconcileNetwork(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.DryRun = false
	req.ExpectedResolutionHash = plan.ResolutionHash
	applied, err := s.ReconcileNetwork(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied.ResolvedPublicIPs) != 1 || applied.ResolvedPublicIPs[0] != "1.1.1.1" {
		t.Fatal("stale IP retained")
	}
	read, err := s.GetNetwork(context.Background(), &GetNetworkRequest{SandboxID: req.SandboxID, NetworkHandle: req.NetworkHandle})
	if err != nil || read.ResolutionHash != applied.ResolutionHash || len(read.ResolvedPublicIPs) != 1 {
		t.Fatal("readback not bound to node resolution")
	}
	persisted, err := s.store.LoadAll()
	if err != nil || persisted[0].RestrictedHostResolution.hash() != applied.ResolutionHash {
		t.Fatal("resolution restart state lost")
	}
}
func TestControlledResolutionRollbackRestoresOldBinding(t *testing.T) {
	s, req, _, _ := strictRuntimeFixture(t)
	if _, err := s.ReconcileNetwork(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	old := s.states[req.SandboxID].RestrictedHostResolution
	lookupRestrictedHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil }
	req.ExpectedPolicyHash = networkPolicyHash(req.CubeNetworkConfig)
	req.DryRun = true
	plan, err := s.ReconcileNetwork(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.DryRun = false
	req.ExpectedResolutionHash = plan.ResolutionHash
	s.store.dir = "/does-not-exist/resolution-test"
	var seen [][]string
	reconcileRestrictedRuntime = func(_ *localService, _ context.Context, state *managedState) error {
		opts := cubeVSTapRegistration(state.CubeNetworkConfig)
		addResolutionToOptions(&opts, state.CubeNetworkConfig, state.RestrictedHostResolution)
		seen = append(seen, opts.ResolvedL7IPs)
		return nil
	}
	if _, err := s.ReconcileNetwork(context.Background(), req); err == nil {
		t.Fatal("failed persistence acknowledged")
	}
	if s.states[req.SandboxID].RestrictedHostResolution.hash() != old.hash() || len(seen) != 2 || seen[0][0] != "1.1.1.1" || seen[1][0] != "198.20.153.89" {
		t.Fatal("rollback retained new DNS set")
	}
}

var _ cubevs.MVMOptions

func TestControlledResolutionCompensationSurvivesCallerCancellation(t *testing.T) {
	s, req, _, _ := strictRuntimeFixture(t)
	s.store.dir = "/does-not-exist/cancelled-resolution-test"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	count := 0
	cleaned := false
	reconcileRestrictedRuntime = func(_ *localService, callCtx context.Context, _ *managedState) error {
		count++
		if count == 1 {
			cancel()
			return nil
		}
		cleaned = callCtx.Err() == nil
		return callCtx.Err()
	}
	if _, err := s.ReconcileNetwork(ctx, req); err == nil {
		t.Fatal("failed write acknowledged")
	}
	if !cleaned || count != 2 || s.states[req.SandboxID].RestrictedHostResolution != nil {
		t.Fatal("caller cancellation defeated compensation")
	}
}
