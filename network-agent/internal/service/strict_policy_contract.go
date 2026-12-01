package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

const restrictedToolsHost = "tools.service.re8ch.com"

func networkPolicyHash(cfg *CubeNetworkConfig) string {
	data, _ := json.Marshal(cfg)
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// Reconciliation is deliberately narrower than sandbox creation: a caller
// cannot turn a restricted existing VM into general network access.
func validateRestrictedHTTPSPolicy(cfg *CubeNetworkConfig) error {
	invalid := fmt.Errorf("only the exact tools HTTPS:443 policy is supported")
	if cfg == nil || cfg.AllowInternetAccess == nil || *cfg.AllowInternetAccess || len(cfg.AllowOut) != 0 || len(cfg.DenyOut) != 0 || len(cfg.Rules) != 2 {
		return invalid
	}
	allow, deny := cfg.Rules[0], cfg.Rules[1]
	if allow == nil || allow.Match == nil || allow.Action == nil || !allow.Action.Allow || allow.Name == "" || len(allow.Action.Inject) != 0 {
		return invalid
	}
	m := allow.Match
	if m.SNI == nil || *m.SNI != restrictedToolsHost || m.Host == nil || *m.Host != restrictedToolsHost || m.Scheme == nil || *m.Scheme != "https" || m.Port == nil || *m.Port != 443 || len(m.Method) != 0 || m.Path != nil {
		return invalid
	}
	if allow.Action.Audit == nil || *allow.Action.Audit != "none" {
		return invalid
	}
	if deny == nil || deny.Name == "" || deny.Name == allow.Name || deny.Match == nil || deny.Action == nil || deny.Action.Allow || len(deny.Action.Inject) != 0 || deny.Action.Audit == nil || *deny.Action.Audit != "none" {
		return invalid
	}
	d := deny.Match
	if d.SNI != nil || d.Host != nil || d.Scheme != nil || d.Port != nil || d.Path != nil || len(d.Method) != 0 {
		return invalid
	}
	return nil
}
