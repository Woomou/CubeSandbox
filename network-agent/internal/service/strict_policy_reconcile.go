package service

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var reconcileRestrictedRuntime = func(s *localService, ctx context.Context, state *managedState) error {
	return s.reconcileState(ctx, state)
}

func (s *localService) reconcileRestrictedPolicy(ctx context.Context, req *ReconcileNetworkRequest) (*ReconcileNetworkResponse, error) {
	if err := validateRestrictedHTTPSPolicy(req.CubeNetworkConfig); err != nil {
		return nil, err
	}
	if req.NetworkHandle == "" || len(req.ExpectedPolicyHash) != 64 || req.IdempotencyKey == "" {
		return nil, fmt.Errorf("exact network handle, policy hash and operation key required")
	}
	// Serialize state publication with get/dump/release. The policy mutex also
	// fences the existing asynchronous egress retry path against stale replay.
	s.mu.Lock()
	defer s.mu.Unlock()
	state, ok := s.lookupStateLocked(req.SandboxID, req.NetworkHandle)
	if !ok || state.SandboxID != req.SandboxID || state.NetworkHandle != req.NetworkHandle {
		return nil, fmt.Errorf("existing network identity mismatch")
	}
	old := state.CubeNetworkConfig
	if old == nil || old.AllowInternetAccess == nil || *old.AllowInternetAccess || len(old.AllowOut) != 0 {
		return nil, fmt.Errorf("only already restricted networks may update")
	}
	actual := networkPolicyHash(old)
	proposed := networkPolicyHash(req.CubeNetworkConfig)
	resolved, err := resolveRestrictedHost(ctx, proposed, req.CubeNetworkConfig)
	if err != nil {
		return nil, err
	}
	response := func(applied bool) *ReconcileNetworkResponse {
		active := state.RestrictedHostResolution
		if !applied {
			active = resolved
		}
		var ips []string
		var expiry string
		var hosts map[string][]string
		if active.validFor(req.CubeNetworkConfig) {
			hosts = active.hosts()
			ips = append([]string(nil), active.IPs...)
			expiry = active.ExpiresAt.UTC().Format(time.RFC3339)
		}
		return &ReconcileNetworkResponse{ResolvedHosts: hosts, ResolvedPublicIPs: ips, ResolutionHash: active.hash(), ResolutionExpiresAt: expiry, SandboxID: state.SandboxID, NetworkHandle: state.NetworkHandle, Converged: applied, PolicyHash: networkPolicyHash(state.CubeNetworkConfig), ProposedPolicyHash: proposed, RestrictedHTTPS: validateRestrictedHTTPSPolicy(state.CubeNetworkConfig) == nil}
	}
	if req.ExpectedPolicyHash != actual {
		if actual == proposed && !req.DryRun && state.RestrictedHostResolution.validFor(req.CubeNetworkConfig) && state.RestrictedHostResolution.hash() == resolved.hash() && req.ExpectedResolutionHash == resolved.hash() {
			return response(true), nil
		}
		return nil, fmt.Errorf("network policy changed; preview again")
	}
	if req.DryRun {
		return response(false), nil
	}
	if req.ExpectedResolutionHash != resolved.hash() {
		return nil, fmt.Errorf("controlled resolution changed; preview again")
	}
	// A 60-second trusted renewal tick must refresh before expiry, with enough
	// margin for its bounded transport; immediate retries still reuse the lease.
	if actual == proposed && state.RestrictedHostResolution.validFor(req.CubeNetworkConfig) && state.RestrictedHostResolution.hash() == resolved.hash() && time.Until(state.RestrictedHostResolution.ExpiresAt) > 90*time.Second {
		return response(true), nil
	}
	if s.egress == nil || !s.egress.Configured() {
		return nil, fmt.Errorf("HTTPS enforcement is unavailable")
	}
	qualified, ok := s.egress.(interface{ StrictHTTPSAvailable(context.Context) error })
	if !ok || qualified.StrictHTTPSAvailable(ctx) != nil {
		return nil, fmt.Errorf("strict HTTPS proxy feature unavailable")
	}
	candidate := *state
	candidate.RestrictedHostResolution = resolved
	candidate.CubeNetworkConfig = cloneCubeNetworkConfig(req.CubeNetworkConfig)
	candidate.pendingEgressPush = false
	candidate.policyKnown = true
	// Install default-deny L7 before admitting any corresponding L3 flow.
	if err := s.egress.PutPolicy(ctx, state.SandboxIP, toEgressInput(candidate.CubeNetworkConfig)); err != nil {
		return nil, fmt.Errorf("HTTPS policy rejected")
	}
	rollback := func() error {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		runtimeErr := reconcileRestrictedRuntime(s, cleanupCtx, state)
		var proxyErr error
		if previous := toEgressInput(old); previous != nil {
			proxyErr = s.egress.PutPolicy(cleanupCtx, state.SandboxIP, previous)
		} else {
			proxyErr = s.egress.DeletePolicy(cleanupCtx, state.SandboxIP)
		}
		return errors.Join(runtimeErr, proxyErr)
	}
	if err := reconcileRestrictedRuntime(s, ctx, &candidate); err != nil {
		if rollback() != nil {
			return nil, fmt.Errorf("network policy application and compensation require recovery")
		}
		return nil, fmt.Errorf("network policy application requires recovery")
	}
	if err := s.store.Save(&candidate.persistedState); err != nil {
		if rollback() != nil {
			return nil, fmt.Errorf("network policy persistence and compensation require recovery")
		}
		return nil, fmt.Errorf("network policy persistence requires recovery")
	}
	s.states[state.SandboxID] = &candidate
	state = &candidate
	return response(true), nil
}
