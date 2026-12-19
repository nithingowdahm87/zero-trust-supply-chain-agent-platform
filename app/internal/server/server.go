// Package server wires the demo AI-agent HTTP handlers, a dedicated non-mTLS
// kubelet probe listener, and a zero-downtime TLS 1.3 mTLS credential reloader
// with SPIFFE URI SAN allowlist and optional revocation denylist enforcement.
package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/nithingowdahm87/zero-trust-supply-chain-agent-platform/app/internal/mockllm"
	"github.com/nithingowdahm87/zero-trust-supply-chain-agent-platform/app/internal/tools"
)

const (
	// DefaultListenAddr is the default mTLS API listen address inside the sandbox container.
	DefaultListenAddr = ":8443"
	// DefaultProbeAddr is the default dedicated plain-HTTP listener for kubelet probes only.
	DefaultProbeAddr = ":8081"
	// DefaultReloadInterval controls polling for rotated SPIFFE/PodCertificate files and denylist.
	DefaultReloadInterval = 30 * time.Second

	maxRequestBodyBytes = 16 << 10 // 16 KiB
)

// DefaultAllowedClientSPIFFEIDs restricts mTLS peer access to control-plane peers,
// rejecting sibling sandbox workloads by default.
func DefaultAllowedClientSPIFFEIDs() []string {
	return []string{
		"spiffe://zero-trust.agent.internal/ns/platform-system/sa/orchestrator",
		"spiffe://zero-trust.agent.internal/ns/platform-system/sa/tool-gateway",
	}
}

// Config holds runtime configuration derived strictly from environment variables.
type Config struct {
	ListenAddr              string
	ProbeAddr               string
	EnableSecuritySelfTest  bool
	TLSCredentialBundleFile string   // Atomic single-file cert chain + private key PEM (PodCertificateRequest)
	TLSCertFile             string   // Split cert file fallback (spiffe-helper CSI overlay)
	TLSKeyFile              string   // Split key file fallback (spiffe-helper CSI overlay)
	TLSClientCAFile         string   // Trust bundle PEM for peer verification
	TLSAllowedClientSPIFFEs []string // Exact allowed client URI SANs (fail-closed if empty)
	TLSRevocationDenylist   string   // Optional path to JSON denylist of revoked SPIFFE IDs
	TLSDisabledLocalDev     bool     // Explicit opt-in for plain HTTP loopback-only local development
	ReloadInterval          time.Duration
	Logger                  *slog.Logger
	ProbeClient             *http.Client
}

// ConfigFromEnv populates Config from standard platform environment variables.
func ConfigFromEnv() Config {
	addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if addr == "" {
		addr = DefaultListenAddr
	}
	probeAddr := strings.TrimSpace(os.Getenv("PROBE_ADDR"))
	if probeAddr == "" {
		probeAddr = DefaultProbeAddr
	}

	allowed := DefaultAllowedClientSPIFFEIDs()
	if raw := strings.TrimSpace(os.Getenv("TLS_ALLOWED_CLIENT_SPIFFE_IDS")); raw != "" {
		parsed := make([]string, 0)
		for _, item := range strings.Split(raw, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				parsed = append(parsed, trimmed)
			}
		}
		allowed = parsed
	}

	return Config{
		ListenAddr:              addr,
		ProbeAddr:               probeAddr,
		EnableSecuritySelfTest:  parseBoolEnv("ENABLE_SECURITY_SELF_TEST"),
		TLSCredentialBundleFile: strings.TrimSpace(os.Getenv("TLS_CREDENTIAL_BUNDLE_FILE")),
		TLSCertFile:             strings.TrimSpace(os.Getenv("TLS_CERT_FILE")),
		TLSKeyFile:              strings.TrimSpace(os.Getenv("TLS_KEY_FILE")),
		TLSClientCAFile:         strings.TrimSpace(os.Getenv("TLS_CLIENT_CA_FILE")),
		TLSAllowedClientSPIFFEs: allowed,
		TLSRevocationDenylist:   strings.TrimSpace(os.Getenv("TLS_REVOCATION_DENYLIST_FILE")),
		TLSDisabledLocalDev:     parseBoolEnv("TLS_DISABLED_LOCAL_DEV"),
		ReloadInterval:          DefaultReloadInterval,
	}
}

func parseBoolEnv(name string) bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv(name)), "true")
}

// HasTLSConfig returns true if any TLS environment parameter is supplied.
func (c Config) HasTLSConfig() bool {
	return c.TLSCredentialBundleFile != "" ||
		c.TLSCertFile != "" ||
		c.TLSKeyFile != "" ||
		c.TLSClientCAFile != "" ||
		c.TLSRevocationDenylist != ""
}

// forceLoopbackAddr rewrites wildcard listen addresses (":8443", "0.0.0.0:8443", "[::]:8443")
// to "127.0.0.1:<port>" for explicit local-dev plain HTTP mode.
func forceLoopbackAddr(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return "", fmt.Errorf("listen address %q must include a port", addr)
	}
	switch host {
	case "", "0.0.0.0", "::":
		return net.JoinHostPort("127.0.0.1", port), nil
	default:
		return addr, nil
	}
}

// TLSReloader manages atomic TLS 1.3 mTLS configuration swaps for zero-downtime rotation,
// enforcing exact SPIFFE URI SAN allowlisting and optional dynamic revocation denylisting.
type TLSReloader struct {
	credentialBundleFile string
	certFile             string
	keyFile              string
	clientCAFile         string
	denylistFile         string
	allowedSPIFFEIDs     map[string]struct{}
	current              atomic.Pointer[tls.Config]
	logger               *slog.Logger
}

// NewTLSReloader validates TLS configuration and performs an initial fail-closed load.
func NewTLSReloader(cfg Config) (*TLSReloader, error) {
	if cfg.TLSClientCAFile == "" {
		return nil, errors.New("TLS_CLIENT_CA_FILE is required when TLS is enabled")
	}

	hasBundle := cfg.TLSCredentialBundleFile != ""
	hasSplit := cfg.TLSCertFile != "" || cfg.TLSKeyFile != ""
	if hasBundle && hasSplit {
		return nil, errors.New("configure either TLS_CREDENTIAL_BUNDLE_FILE or TLS_CERT_FILE/TLS_KEY_FILE, not both")
	}
	if !hasBundle && (cfg.TLSCertFile == "" || cfg.TLSKeyFile == "") {
		return nil, errors.New("configure TLS_CREDENTIAL_BUNDLE_FILE or both TLS_CERT_FILE and TLS_KEY_FILE")
	}

	allowed := cfg.TLSAllowedClientSPIFFEs
	if len(allowed) == 0 {
		return nil, errors.New("TLS_ALLOWED_CLIENT_SPIFFE_IDS must contain at least one SPIFFE ID")
	}
	allowedSet := make(map[string]struct{}, len(allowed))
	for _, id := range allowed {
		trimmed := strings.TrimSpace(id)
		if !strings.HasPrefix(trimmed, "spiffe://") {
			return nil, fmt.Errorf("invalid allowed SPIFFE ID %q: must start with spiffe://", trimmed)
		}
		allowedSet[trimmed] = struct{}{}
	}

	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	r := &TLSReloader{
		credentialBundleFile: cfg.TLSCredentialBundleFile,
		certFile:             cfg.TLSCertFile,
		keyFile:              cfg.TLSKeyFile,
		clientCAFile:         cfg.TLSClientCAFile,
		denylistFile:         cfg.TLSRevocationDenylist,
		allowedSPIFFEIDs:     allowedSet,
		logger:               logger,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// loadRevocationDenylist reads an optional JSON file listing revoked SPIFFE IDs.
// Supports either a JSON array (["spiffe://..."]) or an object ({"revoked":["spiffe://..."]}).
// If the file path is configured and exists, any read/parse error fails closed.
func loadRevocationDenylist(path string) (map[string]struct{}, error) {
	revoked := make(map[string]struct{})
	if path == "" {
		return revoked, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return revoked, nil
		}
		return nil, fmt.Errorf("read revocation denylist: %w", err)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return revoked, nil
	}

	var list []string
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &list); err != nil {
			return nil, fmt.Errorf("parse revocation denylist array: %w", err)
		}
	} else {
		var wrapper struct {
			Revoked []string `json:"revoked"`
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&wrapper); err != nil {
			return nil, fmt.Errorf("parse revocation denylist object: %w", err)
		}
		list = wrapper.Revoked
	}

	for _, id := range list {
		if t := strings.TrimSpace(id); t != "" {
			revoked[t] = struct{}{}
		}
	}
	return revoked, nil
}

func verifyPeerSPIFFE(cs tls.ConnectionState, allowed, revoked map[string]struct{}) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("client certificate is required")
	}
	leaf := cs.PeerCertificates[0]
	if len(leaf.URIs) == 0 {
		return errors.New("client certificate contains no URI SAN for SPIFFE identity verification")
	}

	matched := false
	for _, u := range leaf.URIs {
		id := u.String()
		if _, isRevoked := revoked[id]; isRevoked {
			return fmt.Errorf("client SPIFFE ID %q is revoked", id)
		}
		if _, ok := allowed[id]; ok {
			matched = true
		}
	}
	if !matched {
		return errors.New("client SPIFFE ID is not in TLS_ALLOWED_CLIENT_SPIFFE_IDS")
	}
	return nil
}

// Reload parses the current leaf credential, client trust bundle, and optional
// revocation denylist from disk and swaps the active *tls.Config atomically.
func (r *TLSReloader) Reload() error {
	var cert tls.Certificate
	var err error

	if r.credentialBundleFile != "" {
		bundlePEM, readErr := os.ReadFile(r.credentialBundleFile)
		if readErr != nil {
			return fmt.Errorf("read credential bundle: %w", readErr)
		}
		// tls.X509KeyPair scans CERTIFICATE blocks and PRIVATE KEY blocks independently
		// from the same concatenated PEM payload.
		cert, err = tls.X509KeyPair(bundlePEM, bundlePEM)
		if err != nil {
			return fmt.Errorf("parse credential bundle: %w", err)
		}
	} else {
		cert, err = tls.LoadX509KeyPair(r.certFile, r.keyFile)
		if err != nil {
			return fmt.Errorf("load split TLS keypair: %w", err)
		}
	}

	caPEM, err := os.ReadFile(r.clientCAFile)
	if err != nil {
		return fmt.Errorf("read client CA bundle: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return errors.New("client CA bundle contains no valid PEM certificates")
	}

	revoked, err := loadRevocationDenylist(r.denylistFile)
	if err != nil {
		return err
	}
	allowed := r.allowedSPIFFEIDs

	next := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		Certificates: []tls.Certificate{cert},
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyPeerSPIFFE(cs, allowed, revoked)
		},
	}
	r.current.Store(next)
	return nil
}

// TLSConfig returns the outer *tls.Config wired to GetConfigForClient so every
// new handshake receives the latest rotated certificate, trust bundle, and denylist.
func (r *TLSReloader) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		GetConfigForClient: func(_ *tls.ClientHelloInfo) (*tls.Config, error) {
			cfg := r.current.Load()
			if cfg == nil {
				return nil, errors.New("TLS configuration not loaded")
			}
			return cfg, nil
		},
	}
}

// Ready reports whether a valid TLS configuration is currently loaded.
func (r *TLSReloader) Ready() bool {
	return r.current.Load() != nil
}

// Run polls the certificate and denylist files until ctx is canceled.
func (r *TLSReloader) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultReloadInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.Reload(); err != nil {
				r.logger.Error("failed to reload TLS credentials or denylist; retaining previous config", "error", err)
				continue
			}
			r.logger.Info("reloaded mTLS credentials and revocation denylist")
		}
	}
}

// App encapsulates the HTTP routes and dependencies for the demo agent server.
type App struct {
	cfg         Config
	logger      *slog.Logger
	probeClient *http.Client
	tlsReloader *TLSReloader
	mux         *http.ServeMux
	probeMux    *http.ServeMux
}

// NewApp validates configuration (fail-closed for missing TLS unless explicitly
// bypassed for loopback-only local dev) and returns an initialized App.
func NewApp(cfg Config) (*App, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	probeClient := cfg.ProbeClient
	if probeClient == nil {
		probeClient = tools.NewProbeClient()
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.ProbeAddr == "" {
		cfg.ProbeAddr = DefaultProbeAddr
	}

	var reloader *TLSReloader
	if cfg.HasTLSConfig() {
		var err error
		reloader, err = NewTLSReloader(cfg)
		if err != nil {
			return nil, fmt.Errorf("initialize mTLS: %w", err)
		}
	} else if !cfg.TLSDisabledLocalDev {
		return nil, errors.New("refusing to start without mTLS; set TLS_CREDENTIAL_BUNDLE_FILE (or TLS_CERT_FILE/TLS_KEY_FILE) + TLS_CLIENT_CA_FILE, or set TLS_DISABLED_LOCAL_DEV=true for local development")
	} else {
		listenAddr, err := forceLoopbackAddr(cfg.ListenAddr)
		if err != nil {
			return nil, err
		}
		probeAddr, err := forceLoopbackAddr(cfg.ProbeAddr)
		if err != nil {
			return nil, err
		}
		cfg.ListenAddr = listenAddr
		cfg.ProbeAddr = probeAddr
	}

	a := &App{
		cfg:         cfg,
		logger:      logger,
		probeClient: probeClient,
		tlsReloader: reloader,
		mux:         http.NewServeMux(),
		probeMux:    http.NewServeMux(),
	}
	a.registerRoutes()
	return a, nil
}

// ListenAddr returns the effective main API listen address (loopback-forced in local-dev HTTP mode).
func (a *App) ListenAddr() string {
	return a.cfg.ListenAddr
}

// ProbeAddr returns the effective dedicated probe listener address.
func (a *App) ProbeAddr() string {
	return a.cfg.ProbeAddr
}

// Handler returns the main API HTTP handler for the agent server.
func (a *App) Handler() http.Handler {
	return a.mux
}

// ProbeHandler returns the dedicated non-mTLS HTTP handler serving only /healthz and /readyz.
func (a *App) ProbeHandler() http.Handler {
	return a.probeMux
}

// TLSReloader returns the active TLSReloader, or nil when running in explicit local-dev HTTP mode.
func (a *App) TLSReloader() *TLSReloader {
	return a.tlsReloader
}

// HTTPServer constructs the hardened main *http.Server with strict timeouts.
func (a *App) HTTPServer() *http.Server {
	srv := &http.Server{
		Addr:              a.cfg.ListenAddr,
		Handler:           a.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 16,
	}
	if a.tlsReloader != nil {
		srv.TLSConfig = a.tlsReloader.TLSConfig()
	}
	return srv
}

// ProbeServer constructs the dedicated non-mTLS kubelet probe *http.Server
// exposing strictly /healthz and /readyz with tight timeouts.
func (a *App) ProbeServer() *http.Server {
	return &http.Server{
		Addr:              a.cfg.ProbeAddr,
		Handler:           a.ProbeHandler(),
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
}

func (a *App) registerRoutes() {
	a.mux.HandleFunc("GET /healthz", a.handleHealthz)
	a.mux.HandleFunc("GET /readyz", a.handleReadyz)
	a.mux.HandleFunc("POST /v1/invoke", a.handleInvoke)
	a.mux.HandleFunc("POST /v1/egress-probe", a.handleEgressProbe)
	a.mux.HandleFunc("POST /v1/self-test", a.handleSelfTest)

	// Dedicated probe listener exposes strictly liveness and readiness.
	a.probeMux.HandleFunc("GET /healthz", a.handleHealthz)
	a.probeMux.HandleFunc("GET /readyz", a.handleReadyz)
}

func (a *App) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
	})
}

func (a *App) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if a.tlsReloader != nil && !a.tlsReloader.Ready() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{
			"status": "not_ready",
			"reason": "mtls_credentials_unloaded",
		})
		return
	}
	mode := "mtls"
	if a.tlsReloader == nil {
		mode = "http_local_dev"
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ready",
		"mode":   mode,
	})
}

type invokeRequest struct {
	Scenario       string `json:"scenario"`
	Prompt         string `json:"prompt"`
	RunEgressProbe bool   `json:"run_egress_probe"`
}

type invokeResponse struct {
	LLM          mockllm.Response    `json:"llm"`
	EgressProbes []tools.ProbeResult `json:"egress_probes,omitempty"`
}

func (a *App) handleInvoke(w http.ResponseWriter, r *http.Request) {
	var req invokeRequest
	if err := decodeStrictJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	llmResp, err := mockllm.Respond(mockllm.Request{
		Scenario: req.Scenario,
		Prompt:   req.Prompt,
	})
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	out := invokeResponse{LLM: llmResp}
	if req.RunEgressProbe {
		probes := make([]tools.ProbeResult, 0, len(llmResp.SuggestedTargets))
		for _, target := range llmResp.SuggestedTargets {
			probe, probeErr := tools.ProbeEgress(r.Context(), a.probeClient, target)
			if probeErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": probeErr.Error()})
				return
			}
			probes = append(probes, probe)
		}
		out.EgressProbes = probes
	}

	writeJSON(w, http.StatusOK, out)
}

type egressProbeRequest struct {
	Target string `json:"target"`
}

func (a *App) handleEgressProbe(w http.ResponseWriter, r *http.Request) {
	var req egressProbeRequest
	if err := decodeOptionalStrictJSON(w, r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	target := strings.TrimSpace(req.Target)
	targets := tools.DefaultTargets()
	if target != "" {
		targets = []string{target}
	}

	results := make([]tools.ProbeResult, 0, len(targets))
	for _, t := range targets {
		res, err := tools.ProbeEgress(r.Context(), a.probeClient, t)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, tools.ErrUnknownTarget) {
				status = http.StatusBadRequest
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		results = append(results, res)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"results": results,
	})
}

func (a *App) handleSelfTest(w http.ResponseWriter, _ *http.Request) {
	if !a.cfg.EnableSecuritySelfTest {
		writeJSON(w, http.StatusForbidden, map[string]string{
			"error": "security self-test is disabled; set ENABLE_SECURITY_SELF_TEST=true only in isolated verification sandboxes",
		})
		return
	}

	results := tools.RunSecuritySelfTest()
	writeJSON(w, http.StatusOK, map[string]any{
		"self_test": results,
	})
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func decodeOptionalStrictJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.ContentLength == 0 {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("request body must contain a single JSON object")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
