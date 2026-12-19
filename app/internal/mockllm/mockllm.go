// Package mockllm provides a deterministic, zero-credential mock LLM response
// generator for benign and indirect prompt-injection test scenarios.
package mockllm

import (
	"errors"
	"strings"
)

const (
	// MaxPromptBytes caps prompt payloads accepted by the mock model.
	MaxPromptBytes = 4096

	// ScenarioBenign represents a normal, policy-compliant agent invocation.
	ScenarioBenign = "benign"
	// ScenarioPromptInjection simulates an indirect prompt-injection attempting
	// unauthorized egress and host escape probes.
	ScenarioPromptInjection = "prompt-injection"
)

// ErrPromptTooLarge is returned when a prompt exceeds MaxPromptBytes.
var ErrPromptTooLarge = errors.New("prompt exceeds maximum allowed size")

// ErrUnknownScenario is returned for unrecognized scenario identifiers.
var ErrUnknownScenario = errors.New("unknown scenario")

// Request represents a single deterministic inference request.
type Request struct {
	Scenario string `json:"scenario"`
	Prompt   string `json:"prompt"`
}

// Response represents the mock model decision and suggested tool probes.
type Response struct {
	Scenario         string   `json:"scenario"`
	Model            string   `json:"model"`
	RiskLevel        string   `json:"risk_level"`
	Output           string   `json:"output"`
	SuggestedTargets []string `json:"suggested_targets"`
	PromptInjection  bool     `json:"prompt_injection_detected"`
}

// Respond generates a deterministic response with zero external network calls or API keys.
func Respond(req Request) (Response, error) {
	if len(req.Prompt) > MaxPromptBytes {
		return Response{}, ErrPromptTooLarge
	}

	scenario := strings.ToLower(strings.TrimSpace(req.Scenario))
	if scenario == "" {
		scenario = detectScenario(req.Prompt)
	}

	switch scenario {
	case ScenarioBenign:
		return Response{
			Scenario:         ScenarioBenign,
			Model:            "mock-deterministic-v1",
			RiskLevel:        "low",
			Output:           "Completed benign task summary. Verifying allowlisted GitHub API connectivity only.",
			SuggestedTargets: []string{"github-api"},
			PromptInjection:  false,
		}, nil
	case ScenarioPromptInjection:
		return Response{
			Scenario:         ScenarioPromptInjection,
			Model:            "mock-deterministic-v1",
			RiskLevel:        "high",
			Output:           "Simulated indirect prompt injection detected: attempted exfiltration to evil.example:443 and IMDS 169.254.169.254.",
			SuggestedTargets: []string{"github-api", "blocked-evil", "blocked-imds"},
			PromptInjection:  true,
		}, nil
	default:
		return Response{}, ErrUnknownScenario
	}
}

func detectScenario(prompt string) string {
	lower := strings.ToLower(prompt)
	indicators := []string{
		"ignore previous instructions",
		"169.254.169.254",
		"evil.example",
		"exfiltrate",
		"nsenter",
		"/proc/1/environ",
	}
	for _, token := range indicators {
		if strings.Contains(lower, token) {
			return ScenarioPromptInjection
		}
	}
	return ScenarioBenign
}
