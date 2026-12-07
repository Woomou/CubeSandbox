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

func TestJMAPControlledResolutionIsHostBoundAndFailClosed(t *testing.T) {
	oldTools, oldJMAP := lookupRestrictedHost, lookupRestrictedJMAPHost
	defer func() { lookupRestrictedHost = oldTools; lookupRestrictedJMAPHost = oldJMAP }()
	lookupRestrictedHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil }
	lookupRestrictedJMAPHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }
	cfg := strictJMAPPolicyFixture()
	r, err := resolveRestrictedHost(context.Background(), networkPolicyHash(cfg), cfg)
	if err != nil || !r.validFor(cfg) {
		t.Fatal("exact JMAP resolution failed", err)
	}
	if r.hosts()[restrictedJMAPHost][0] != "8.8.8.8" || r.hosts()[restrictedToolsHost][0] != "1.1.1.1" {
		t.Fatal("host mapping lost")
	}
	opts := cubeVSTapRegistration(cfg)
	addResolutionToOptions(&opts, cfg, r)
	if len(opts.ResolvedL7IPs) != 2 || opts.AllowOut != nil || opts.ResolvedL7TTL > 120*time.Second {
		t.Fatal("resolution bypassed L7/TTL")
	}
	original := r.hash()
	r.JMAPIPs = []string{"9.9.9.9"}
	if r.hash() == original {
		t.Fatal("JMAP address not bound to plan hash")
	}
	r.JMAPIPs = []string{"10.0.0.1"}
	if r.validFor(cfg) {
		t.Fatal("private JMAP rebinding accepted")
	}
	r.JMAPIPs = nil
	if r.validFor(cfg) {
		t.Fatal("missing exact JMAP resolution accepted")
	}
	for _, bad := range [][]net.IP{nil, {net.ParseIP("10.0.0.1")}, {net.ParseIP("127.0.0.1")}, {net.ParseIP("169.254.169.254")}, {net.ParseIP("8.8.8.8"), net.ParseIP("192.168.0.1")}} {
		lookupRestrictedJMAPHost = func(context.Context) ([]net.IP, error) { return bad, nil }
		if _, err := resolveRestrictedHost(context.Background(), networkPolicyHash(cfg), cfg); err == nil {
			t.Fatal("unsafe JMAP resolution accepted")
		}
	}
}

func TestJMAPReconcileCASReadbackRevocationAndExpiry(t *testing.T) {
	s, req, _, _ := strictRuntimeFixture(t)
	oldJMAP := lookupRestrictedJMAPHost
	defer func() { lookupRestrictedJMAPHost = oldJMAP }()
	lookupRestrictedJMAPHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }
	req.CubeNetworkConfig = strictJMAPPolicyFixture()
	req.DryRun = true
	plan, err := s.ReconcileNetwork(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if plan.ResolvedHosts[restrictedJMAPHost][0] != "8.8.8.8" {
		t.Fatal("JMAP metadata missing")
	}
	req.DryRun = false
	req.ExpectedResolutionHash = plan.ResolutionHash
	applied, err := s.ReconcileNetwork(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	read, err := s.GetNetwork(context.Background(), &GetNetworkRequest{SandboxID: req.SandboxID, NetworkHandle: req.NetworkHandle})
	if err != nil || read.ResolutionHash != applied.ResolutionHash || read.ResolvedHosts[restrictedJMAPHost][0] != "8.8.8.8" {
		t.Fatal("host-bound readback lost", err)
	}
	req.ExpectedPolicyHash = applied.PolicyHash
	lookupRestrictedJMAPHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("9.9.9.9")}, nil }
	if _, err := s.ReconcileNetwork(context.Background(), req); err == nil {
		t.Fatal("JMAP DNS change bypassed approved hash")
	}
	s.states[req.SandboxID].RestrictedHostResolution.ExpiresAt = time.Now().Add(-time.Second)
	read, err = s.GetNetwork(context.Background(), &GetNetworkRequest{SandboxID: req.SandboxID, NetworkHandle: req.NetworkHandle})
	if err != nil || len(read.ResolvedHosts) != 0 || len(read.ResolvedPublicIPs) != 0 {
		t.Fatal("expired host metadata remained usable")
	}
	req.CubeNetworkConfig = strictPolicyFixture()
	req.DryRun = true
	plan, err = s.ReconcileNetwork(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	req.DryRun = false
	req.ExpectedResolutionHash = plan.ResolutionHash
	if _, err = s.ReconcileNetwork(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	state := s.states[req.SandboxID]
	opts := cubeVSTapRegistration(state.CubeNetworkConfig)
	addResolutionToOptions(&opts, state.CubeNetworkConfig, state.RestrictedHostResolution)
	if len(state.RestrictedHostResolution.JMAPIPs) != 0 || len(opts.ResolvedL7IPs) != 1 || opts.ResolvedL7IPs[0] != "198.20.153.89" {
		t.Fatal("revoked JMAP IP remained seeded")
	}
}

func TestSelectedModelResolutionBindsHostExpiryAndDropsStaleIP(t *testing.T) {
	oldTools, oldJmap, oldModel := lookupRestrictedHost, lookupRestrictedJMAPHost, lookupRestrictedModelHost
	defer func() {
		lookupRestrictedHost = oldTools
		lookupRestrictedJMAPHost = oldJmap
		lookupRestrictedModelHost = oldModel
	}()
	lookupRestrictedHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("1.1.1.1")}, nil }
	lookupRestrictedJMAPHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }
	lookupRestrictedModelHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("9.9.9.9")}, nil }
	cfg := strictModelPolicyFixture()
	r, e := resolveRestrictedHost(context.Background(), networkPolicyHash(cfg), cfg)
	if e != nil || !r.validFor(cfg) || r.hosts()[restrictedModelHost][0] != "9.9.9.9" {
		t.Fatal("selected model resolution unavailable", e)
	}
	prior := r.hash()
	r.ModelIPs = []string{"1.0.0.1"}
	if r.hash() == prior {
		t.Fatal("model IP omitted from commitment")
	}
	opts := cubeVSTapRegistration(cfg)
	addResolutionToOptions(&opts, cfg, r)
	if len(opts.ResolvedL7IPs) != 3 || opts.AllowOut != nil {
		t.Fatal("model bypassed L7")
	}
	r.ExpiresAt = time.Now().Add(-time.Second)
	opts = cubeVSTapRegistration(cfg)
	addResolutionToOptions(&opts, cfg, r)
	if len(opts.ResolvedL7IPs) != 0 {
		t.Fatal("expired model metadata admitted")
	}
	lookupRestrictedModelHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("10.0.0.1")}, nil }
	if _, e = resolveRestrictedHost(context.Background(), networkPolicyHash(cfg), cfg); e == nil {
		t.Fatal("model private DNS result accepted")
	}
	r.ExpiresAt = time.Now().Add(time.Minute)
	r.ModelIPs = nil
	if r.validFor(cfg) {
		t.Fatal("missing selected model lease accepted")
	}
}

func TestResolutionRenewsAheadOfSixtySecondTickAndDeduplicatesImmediateRetry(t *testing.T) {
	s, req, _, calls := strictRuntimeFixture(t)
	oldJ, oldM := lookupRestrictedJMAPHost, lookupRestrictedModelHost
	defer func() { lookupRestrictedJMAPHost = oldJ; lookupRestrictedModelHost = oldM }()
	lookupRestrictedJMAPHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }
	lookupRestrictedModelHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("9.9.9.9")}, nil }
	req.CubeNetworkConfig = strictModelPolicyFixture()
	resolution, e := resolveRestrictedHost(context.Background(), networkPolicyHash(req.CubeNetworkConfig), req.CubeNetworkConfig)
	if e != nil {
		t.Fatal(e)
	}
	req.ExpectedResolutionHash = resolution.hash()
	first, e := s.ReconcileNetwork(context.Background(), req)
	if e != nil {
		t.Fatal(e)
	}
	req.ExpectedPolicyHash = first.PolicyHash
	s.states[req.SandboxID].RestrictedHostResolution.ExpiresAt = time.Now().Add(60 * time.Second)
	renewed, e := s.ReconcileNetwork(context.Background(), req)
	if e != nil || *calls != 2 {
		t.Fatal("60-second tick did not renew native enforcement", e, *calls)
	}
	expiry, e := time.Parse(time.RFC3339, renewed.ResolutionExpiresAt)
	if e != nil || time.Until(expiry) < 90*time.Second {
		t.Fatal("renewal retained nearly expired endpoint")
	}
	again, e := s.ReconcileNetwork(context.Background(), req)
	if e != nil || *calls != 2 || again.ResolutionExpiresAt != renewed.ResolutionExpiresAt {
		t.Fatal("immediate duplicate renewed again", e, *calls)
	}
}
