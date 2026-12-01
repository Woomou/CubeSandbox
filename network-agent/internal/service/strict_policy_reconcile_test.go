package service

import (
	"context"
	"errors"
	"github.com/tencentcloud/CubeSandbox/network-agent/internal/cubeegress"
	"net"
	"testing"
)

type strictFakeEgress struct {
	puts, deletes     int
	unavailable, fail bool
}

func (f *strictFakeEgress) Configured() bool { return true }
func (f *strictFakeEgress) StrictHTTPSAvailable(context.Context) error {
	if f.unavailable {
		return errors.New("old proxy")
	}
	return nil
}
func (f *strictFakeEgress) PutPolicy(context.Context, string, *cubeegress.PolicyInput) error {
	f.puts++
	if f.fail {
		return errors.New("unavailable")
	}
	return nil
}
func (f *strictFakeEgress) DeletePolicy(context.Context, string) error { f.deletes++; return nil }
func strictRuntimeFixture(t *testing.T) (*localService, *ReconcileNetworkRequest, *strictFakeEgress, *int) {
	t.Helper()
	oldLookup := lookupRestrictedHost
	lookupRestrictedHost = func(context.Context) ([]net.IP, error) { return []net.IP{net.ParseIP("198.20.153.89")}, nil }
	t.Cleanup(func() { lookupRestrictedHost = oldLookup })
	store, err := newStateStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	no := false
	state := &managedState{persistedState: persistedState{SandboxID: "existing", NetworkHandle: "handle-existing", TapIfIndex: 42, SandboxIP: "172.16.0.2", CubeNetworkConfig: &CubeNetworkConfig{AllowInternetAccess: &no}}}
	egress := &strictFakeEgress{}
	s := &localService{store: store, states: map[string]*managedState{"existing": state}, egress: egress}
	old := reconcileRestrictedRuntime
	calls := 0
	reconcileRestrictedRuntime = func(_ *localService, _ context.Context, _ *managedState) error {
		calls++
		if egress.puts == 0 {
			t.Error("kernel opened before HTTPS policy")
		}
		return nil
	}
	t.Cleanup(func() { reconcileRestrictedRuntime = old })
	request := &ReconcileNetworkRequest{SandboxID: "existing", NetworkHandle: "handle-existing", IdempotencyKey: "approved-operation", ExpectedPolicyHash: networkPolicyHash(state.CubeNetworkConfig), CubeNetworkConfig: strictPolicyFixture()}
	resolution, err := resolveRestrictedHost(context.Background(), networkPolicyHash(request.CubeNetworkConfig))
	if err != nil {
		t.Fatal(err)
	}
	request.ExpectedResolutionHash = resolution.hash()
	return s, request, egress, &calls
}
func TestStrictPolicyDryRunApplyReplayAndPersistence(t *testing.T) {
	s, req, egress, calls := strictRuntimeFixture(t)
	req.DryRun = true
	plan, err := s.ReconcileNetwork(context.Background(), req)
	if err != nil || plan.Converged || egress.puts != 0 || *calls != 0 {
		t.Fatal("preview performed writes", err)
	}
	req.DryRun = false
	result, err := s.ReconcileNetwork(context.Background(), req)
	if err != nil || !result.Converged || !result.RestrictedHTTPS || result.PolicyHash != plan.ProposedPolicyHash || *calls != 1 {
		t.Fatal("policy failed to converge", err)
	}
	if s.states["existing"].TapIfIndex != 42 || s.states["existing"].NetworkHandle != "handle-existing" {
		t.Fatal("existing VM network replaced")
	}
	read, err := s.GetNetwork(context.Background(), &GetNetworkRequest{SandboxID: req.SandboxID, NetworkHandle: req.NetworkHandle})
	if err != nil || read.PolicyHash != result.PolicyHash || !read.RestrictedHTTPS {
		t.Fatal("readback mismatch")
	}
	persisted, err := s.store.LoadAll()
	if err != nil || len(persisted) != 1 || networkPolicyHash(persisted[0].CubeNetworkConfig) != result.PolicyHash {
		t.Fatal("restart policy lost", err)
	}
	if _, err = s.ReconcileNetwork(context.Background(), req); err != nil || *calls != 1 {
		t.Fatal("replay changed network", err)
	}
}
func TestStrictPolicyRejectsStaleHandleAndUnavailableEnforcement(t *testing.T) {
	for _, scenario := range []string{"stale", "wrong-handle", "old-proxy", "proxy-failure", "disk-failure"} {
		t.Run(scenario, func(t *testing.T) {
			s, req, egress, calls := strictRuntimeFixture(t)
			before := networkPolicyHash(s.states["existing"].CubeNetworkConfig)
			switch scenario {
			case "stale":
				req.ExpectedPolicyHash = "wrong"
			case "wrong-handle":
				req.NetworkHandle = "different"
			case "old-proxy":
				egress.unavailable = true
			case "proxy-failure":
				egress.fail = true
			case "disk-failure":
				s.store.dir = "/does-not-exist/restricted-policy-test"
			}
			if _, err := s.ReconcileNetwork(context.Background(), req); err == nil {
				t.Fatal("unsafe/partial update acknowledged")
			}
			if networkPolicyHash(s.states["existing"].CubeNetworkConfig) != before {
				t.Fatal("failed update published desired state")
			}
			if scenario == "disk-failure" && (*calls != 2 || egress.deletes != 1) {
				t.Fatal("failed persistence did not restore restricted network")
			}
		})
	}
}
