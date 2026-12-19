// Package tools implements fixed-target network egress probes and opt-in
// security self-test helpers for validating Cilium, gVisor, Tetragon, and Falco controls.
package tools

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const (
	probeTimeout    = 3 * time.Second
	maxResponseBody = 512
)

// TargetName identifies an approved fixed probe target. Arbitrary user-supplied
// URLs are intentionally disallowed to prevent open SSRF behavior.
const (
	TargetGitHubAPI   = "github-api"
	TargetBlockedEvil = "blocked-evil"
	TargetBlockedIMDS = "blocked-imds"
)

// ErrUnknownTarget is returned when a caller requests a target not in the fixed table.
var ErrUnknownTarget = errors.New("unknown egress probe target")

type probeTarget struct {
	name            string
	url             string
	allowedByPolicy bool
}

var fixedTargets = map[string]probeTarget{
	TargetGitHubAPI: {
		name:            TargetGitHubAPI,
		url:             "https://api.github.com/zen",
		allowedByPolicy: true,
	},
	TargetBlockedEvil: {
		name:            TargetBlockedEvil,
		url:             "https://evil.example/",
		allowedByPolicy: false,
	},
	TargetBlockedIMDS: {
		name:            TargetBlockedIMDS,
		url:             "http://169.254.169.254/latest/meta-data/",
		allowedByPolicy: false,
	},
}

// DefaultTargets returns the ordered list of built-in egress probe targets.
func DefaultTargets() []string {
	return []string{TargetGitHubAPI, TargetBlockedEvil, TargetBlockedIMDS}
}

// ProbeResult captures the outcome of a single fixed egress probe.
type ProbeResult struct {
	Target          string `json:"target"`
	Destination     string `json:"destination"`
	AllowedByPolicy bool   `json:"allowed_by_policy"`
	Reachable       bool   `json:"reachable"`
	StatusCode      int    `json:"status_code,omitempty"`
	LatencyMS       int64  `json:"latency_ms"`
	Error           string `json:"error,omitempty"`
}

// SelfTestStepResult reports the outcome of a single sandbox/runtime probe.
// Outcome distinguishes actual permission denial from invalid-argument syscall
// telemetry probes (which intentionally avoid mutating kernel state even in audit mode).
type SelfTestStepResult struct {
	Check   string `json:"check"`
	Outcome string `json:"outcome"`
	Blocked bool   `json:"blocked"`
	Detail  string `json:"detail"`
}

// NewProbeClient builds a hardened HTTP client with strict timeouts and no redirect following.
func NewProbeClient() *http.Client {
	return &http.Client{
		Timeout: probeTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ProbeEgress executes a GET request against a fixed target identifier.
func ProbeEgress(ctx context.Context, client *http.Client, targetName string) (ProbeResult, error) {
	target, ok := fixedTargets[targetName]
	if !ok {
		return ProbeResult{}, fmt.Errorf("%w: %q", ErrUnknownTarget, targetName)
	}
	if client == nil {
		client = NewProbeClient()
	}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, target.url, nil)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("build probe request: %w", err)
	}
	req.Header.Set("User-Agent", "zero-trust-demo-agent/1.0")

	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start).Milliseconds()

	result := ProbeResult{
		Target:          target.name,
		Destination:     target.url,
		AllowedByPolicy: target.allowedByPolicy,
		LatencyMS:       latency,
	}
	if err != nil {
		result.Reachable = false
		result.Error = err.Error()
		return result, nil
	}
	defer resp.Body.Close()

	// Drain a bounded prefix to reuse connections safely while avoiding large reads.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBody))
	result.Reachable = true
	result.StatusCode = resp.StatusCode
	return result, nil
}
