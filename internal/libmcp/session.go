package libmcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	metadata "mcpxray/internal/metadata"
	"mcpxray/proto"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// DCRUnauthorizedError is returned when the server does not support DCR (403),
// we attempted connection without auth, and the server responded with Unauthorized.
// Use this error's message in findings to tell users to add oauth_client_id.
type DCRUnauthorizedError struct {
	ServerName string
}

func (e *DCRUnauthorizedError) Error() string {
	return fmt.Sprintf("MCP server '%s' does not support DCR (403). Add \"oauth_client_id\" to this server in your MCP config to connect. See examples/mcp_configs/README.md.\nAttempting connection without authentication...", e.ServerName)
}

// SDKSession wraps the official MCP SDK session to match our interface
type SDKSession struct {
	Session   *mcp.ClientSession
	Client    *mcp.Client
	Type      proto.MCPTransportType
	Transport mcp.Transport
	cancel    context.CancelFunc // ends the context the transport connected with
	secrets   []string           // the config's and environment's values that Redact masks
}

// Redact masks the config's secrets in an error from a call made after connect,
// such as tools/list, before it becomes an outcome reason or a finding.
func (s *SDKSession) Redact(err error) error {
	msg := redact(err.Error(), s.secrets, false)
	return &redactedError{msg: msg, brief: msg, err: err}
}

// connectTimeout bounds initialize unless the config sets its own, so a child
// that prints only non-JSON and waits, or a remote server that never answers,
// fails instead of hanging.
const connectTimeout = 60 * time.Second

// NewSDKSession creates a new session using the official MCP SDK
func NewSDKSession(ctx context.Context, cfg MCPServerConfig) (*SDKSession, error) {
	client := mcp.NewClient(&mcp.Implementation{
		Name:    metadata.Name,
		Version: metadata.Version,
	}, nil)

	var transport mcp.Transport
	var dcrSkipped bool
	var secrets []string  // config and environment values that must never appear in an error
	var retryLogin bool   // a refreshed stored login was used, so a 401 is worth one browser login
	var stderr outputTail // what a stdio child wrote to stderr, for the connect error
	var stdout outputTail // what it wrote to stdout before its first message, likewise

	// Determine transport type
	transportType := ClassifyTransport(cfg)
	switch transportType {
	case proto.MCPTransportType_MCP_TRANSPORT_TYPE_STDIO:
		if cfg.Command == nil {
			return nil, fmt.Errorf("no command specified for STDIO transport")
		}

		// Build command
		commandStr := strings.TrimSpace(*cfg.Command)
		parts := strings.Fields(commandStr)
		var executable string
		var commandArgs []string

		if len(parts) > 1 {
			executable = parts[0]
			commandArgs = append(parts[1:], cfg.Args...)
		} else {
			executable = commandStr
			commandArgs = cfg.Args
		}

		cmd := exec.Command(executable, commandArgs...)
		if cfg.Env != nil {
			cmd.Env = append(os.Environ(), envToSlice(cfg.Env)...)
		}
		// Inherited values count too: the child may echo any of them.
		for _, kv := range cmd.Environ() {
			if _, v, _ := strings.Cut(kv, "="); len(v) >= 8 { // shorter values such as "1" or "true" would mangle unrelated text
				secrets = append(secrets, v)
			}
		}
		for _, v := range cfg.Env { // configured values in parts too: AUTH_HEADER="Bearer <token>"
			secrets = append(secrets, valueParts(v)...)
		}
		secrets = secretParts(append(secrets, argSecrets(commandArgs)...))
		stderr.secrets, stdout.secrets = secrets, secrets
		cmd.Stderr = &stderr
		cmd.WaitDelay = stdioPipeWait // a grandchild holding stderr open must not block Wait

		stdio, err := startStdio(cmd, &stdout)
		if err != nil {
			// exec reports only the executable token: mask a NAME=<value> before the
			// command, not the paths inherited values name (USERPROFILE, APPDATA).
			msg := "failed to connect: " + err.Error()
			if _, v, ok := strings.Cut(executable, "="); ok {
				msg = redact(msg, secretParts([]string{v}), false)
			}
			return nil, &redactedError{msg: msg, brief: msg, err: err}
		}
		transport = stdio

	case proto.MCPTransportType_MCP_TRANSPORT_TYPE_HTTP:
		httpClient, dcrSkippedAuth, err := newHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
		dcrSkipped = dcrSkippedAuth
		secrets = transportSecrets(cfg, httpClient)
		retryLogin = httpClient.Transport.(*headerTransport).refreshed && !cfg.NonInteractive
		transport = &mcp.StreamableClientTransport{
			Endpoint:   *cfg.URL,
			HTTPClient: httpClient,
		}
	case proto.MCPTransportType_MCP_TRANSPORT_TYPE_SSE:
		httpClient, dcrSkippedAuth, err := newHTTPClient(cfg)
		if err != nil {
			return nil, err
		}
		dcrSkipped = dcrSkippedAuth
		secrets = transportSecrets(cfg, httpClient)
		retryLogin = httpClient.Transport.(*headerTransport).refreshed && !cfg.NonInteractive
		transport = &mcp.SSEClientTransport{
			Endpoint:   *cfg.URL,
			HTTPClient: httpClient,
		}

	default:
		return nil, fmt.Errorf("unsupported transport type: %v", transportType)
	}

	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = connectTimeout
	}
	// SSE reads its stream with the context it connects with, so that context
	// lives as long as the session; the timer cancels it only while initialize runs.
	connectCtx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(timeout, cancel)
	session, err := client.Connect(connectCtx, transport, nil)
	// A timeout only when the timer is what ended Connect: a server error that came
	// first stays as it is, even if the timer fires while the SDK cleans up.
	if !timer.Stop() && (err == nil || (errors.Is(err, context.Canceled) && ctx.Err() == nil)) {
		if err == nil {
			_ = session.Close()
		}
		err = fmt.Errorf("%w after %v", context.DeadlineExceeded, timeout)
	}
	if err != nil {
		cancel()
		if retryLogin && OutcomeForError(err) == OutcomeAuthRequired {
			// Scope step-up, an audience change or a revocation: the refreshed token is
			// not enough, so log in in the browser once instead of reporting auth_required.
			fmt.Printf("Warning: MCP server '%s' refused the refreshed stored login; logging in again\n", cfg.Name)
			cfg.skipStoredLogin = true
			return NewSDKSession(ctx, cfg)
		}
		if dcrSkipped && strings.Contains(err.Error(), "Unauthorized") {
			return nil, &DCRUnauthorizedError{ServerName: cfg.Name}
		}
		var output []string
		if tail := stderr.String(); tail != "" {
			output = append(output, "stderr: "+tail)
		}
		if tail := stdout.String(); tail != "" {
			output = append(output, "stdout: "+tail)
		}
		brief := redact("failed to connect: "+err.Error(), secrets, false)
		msg := brief
		if len(output) > 0 {
			// The SDK error stays last: OutcomeForError classifies by its suffix.
			msg = redact(fmt.Sprintf("failed to connect (%s): %v", strings.Join(output, "; "), err), secrets, false)
		}
		return nil, &redactedError{msg: msg, brief: brief, err: err}
	}

	return &SDKSession{
		Session:   session,
		Client:    client,
		Type:      transportType,
		Transport: transport,
		cancel:    cancel,
		secrets:   secrets,
	}, nil
}

// transportSecrets returns what a remote error can echo: the URL's and the
// headers' values, including a bearer OAuth discovery added for this client.
func transportSecrets(cfg MCPServerConfig, c *http.Client) []string {
	return remoteSecrets(*cfg.URL, c.Transport.(*headerTransport).headers)
}

func newHTTPClient(cfg MCPServerConfig) (*http.Client, bool, error) {
	// Note: The official SDK does not yet support HTTP transport directly
	// Return error to fall back to custom implementation
	if cfg.URL == nil {
		return nil, false, fmt.Errorf("no URL specified for HTTP transport")
	}
	url := *cfg.URL

	// Create HTTP client with custom transport that adds headers
	httpClient := &http.Client{
		Timeout: 20 * time.Second,
	}

	dcrSkippedAuth := false
	// A stored credential logs in without a browser; a configured Authorization wins over it.
	refreshed := false
	useStored := !cfg.skipStoredLogin && !hasAccessToken(cfg.Headers)
	if useStored && cfg.CredentialsFile != "" && cfg.Credentials != nil { // another run may have rotated it since this one started
		disk, err := LoadCredentials(cfg.CredentialsFile)
		// Never spend the token loaded at startup, which may be spent; a server with no
		// stored login has none to spend, so an unreadable file does not fail it.
		if _, stored := cfg.Credentials[url]; err != nil && stored {
			return nil, false, err
		}
		if c, ok := disk[url]; ok {
			cfg.Credentials[url] = c
		}
	}
	cred, usable, why := cfg.storedLogin(url)
	if useStored && why != "" {
		fmt.Printf("Stored login for MCP server '%s' not used: %s\n", cfg.Name, why)
	}
	if useStored && usable {
		accessToken, err := cred.refresh(url)
		switch {
		case err == nil:
			cfg.Credentials[url] = cred // keeps a rotated refresh token
			cfg.saveCredentials(url)
			cfg.Headers = withBearer(cfg.Headers, accessToken)
			refreshed = true
		case cfg.NonInteractive:
			return nil, false, err
		default:
			// Only a refused token (CredentialError) is worth a fresh browser login; a
			// transient or transport outage stays a failure, not auth_required after an
			// unauthenticated retry that hides the real cause.
			var ce *CredentialError
			if !errors.As(err, &ce) {
				return nil, false, err
			}
			fmt.Printf("Warning: stored credential for MCP server '%s' refused: %v; logging in again\n", cfg.Name, err)
		}
	}
	if !cfg.NonInteractive && !hasAccessToken(cfg.Headers) {
		oauthConfig := NewOAuthConfig(url, cfg.OAuthClientID, cfg.OAuthClientSecret, cfg.RedirectURI)
		oauthConfig.ClientFromAuth = cfg.OAuthClientFromAuth
		accessToken, cred, err := oauthConfig.OauthDiscovery()
		if err != nil {
			switch {
			case errors.Is(err, ErrDCRForbidden) && cfg.OAuthClientID == "":
				// DCR 403 with no configured client: show the hint and let the anonymous
				// attempt report auth_required.
				dcrSkippedAuth = true
				fmt.Printf("MCP server '%s' does not support DCR (403). Add \"oauth_client_id\" to this server in your MCP config to connect. See examples/mcp_configs/README.md.\n", cfg.Name)
				fmt.Printf("Attempting connection without authentication...\n")
			case oauthConfig.probeUnauthorized && !hasCredentialHeader(cfg.Headers):
				// The server requires auth (the unauthenticated probe returned 401): report
				// the real login or discovery failure, never hide it behind an anonymous 401.
				// The probe carries no configured headers, so with an X-API-Key or similar
				// configured, its 401 says nothing about that key: connect with it instead.
				return nil, false, err
			default:
				// Optional-auth server: the unauthenticated probe answered, so a declined or
				// failed login falls back to the anonymous connection.
				fmt.Printf("Warning: OAuth discovery failed: %s\n", redact(err.Error(), remoteSecrets(url, cfg.Headers), false))
				fmt.Printf("Attempting connection without authentication...\n")
			}
		} else if accessToken != "" {
			cfg.Headers = withBearer(cfg.Headers, accessToken)
			if cfg.Credentials != nil {
				// One not kept leaves the stored entry alone: another config entry for this
				// URL, with its own pin, may still use it.
				if cred != nil && keepable(url, *cred, cfg.OAuthTokenEndpoint) {
					cfg.Credentials[url] = *cred
					cfg.saveCredentials(url)
				} else {
					fmt.Printf("Login for MCP server '%s' not kept: %s\n", cfg.Name, cfg.notKeepable())
				}
			}
		}
		// If we cannot discover the access token, just continue with the existing headers
		// the server might not require authentication
	}

	// The configured headers go to the configured origin only, so a redirect or
	// an SSE endpoint event cannot carry them to another, or to plain http.
	scheme, host := "", ""
	if req, err := http.NewRequest(http.MethodGet, url, nil); err == nil {
		scheme, host = req.URL.Scheme, hostKey(req.URL)
	}
	httpClient.Transport = &headerTransport{
		base:      http.DefaultTransport,
		headers:   cfg.Headers,
		scheme:    scheme,
		host:      host,
		refreshed: refreshed,
	}

	return httpClient, dcrSkippedAuth, nil
}

// Close closes the session
func (s *SDKSession) Close() error {
	if s.cancel != nil {
		defer s.cancel()
	}
	// Add timeout to prevent hanging when MCP server is stuck
	done := make(chan error, 1)
	go func() {
		done <- s.Session.Close()
	}()

	select {
	case err := <-done:
		return err
	case <-time.After(30 * time.Second):
		// Timeout after 30 seconds - the MCP server might be stuck.
		// For stdio, Session.Close escalates to SIGTERM and SIGKILL (stdinCloser); this only bounds how long we wait for that.
		return fmt.Errorf("session close timed out after 30 seconds")
	}
}

// headerTransport wraps an http.RoundTripper and adds the configured headers to
// requests for the configured origin, plus a User-Agent when they do not set one.
type headerTransport struct {
	base      http.RoundTripper
	headers   map[string]string
	scheme    string // with host, the only origin the configured headers are sent to
	host      string
	refreshed bool // the bearer came from a refreshed stored login
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Clone the request to avoid modifying the original
	req = req.Clone(req.Context())

	// The configured headers go to the configured origin, and never again once a
	// redirect chain has left its host, as Go strips them (Go also allows the host's
	// subdomains; this does not). A same-host http hop only withholds them for that
	// hop. A User-Agent is no credential, so a configured one goes everywhere.
	same := t.isOrigin(req.URL)
	for r := req.Response; same && r != nil && r.Request != nil; r = r.Request.Response {
		same = sameHost(hostKey(r.Request.URL), t.host)
	}
	withheld := false
	for k, v := range t.headers {
		if same || strings.EqualFold(k, "User-Agent") {
			req.Header.Set(k, v)
		} else if isCredentialHeader(k) {
			withheld = true
		}
	}
	if !same {
		req.Header.Del("Referer") // Go sets it to the previous URL, which may hold a key
	}
	// Go would otherwise send User-Agent: Go-http-client/1.1, which some servers refuse.
	// An explicitly empty configured value means send none, so test presence, not emptiness.
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header.Set("User-Agent", metadata.Name+"/"+metadata.Version)
	}

	resp, err := t.base.RoundTrip(req)
	// A 401 from an origin the credential was withheld from is a wrong endpoint, not
	// a missing credential, on connect and on every later call; the error must not end
	// in "Unauthorized", which OutcomeForError reads as auth_required.
	if err == nil && withheld && resp.StatusCode == http.StatusUnauthorized {
		if req.Method == http.MethodGet && req.Header.Get("Mcp-Protocol-Version") != "" {
			// The streamable client's optional SSE stream: an error would be retried with
			// backoff until it fails the session. As a response its first GET is skipped,
			// and a reconnect ends as Misdirected Request (failed), not auth_required.
			resp.StatusCode, resp.Status = http.StatusMisdirectedRequest, "421 Misdirected Request"
			return resp, nil
		}
		_ = resp.Body.Close()
		return nil, fmt.Errorf("answered 401; the configured credentials are sent only to %s://%s", t.scheme, t.host)
	}
	return resp, err
}

// isOrigin reports whether u is the configured origin, or its https form: an
// upgrade on the same host protects the credential, a downgrade would expose it.
func (t *headerTransport) isOrigin(u *url.URL) bool {
	return sameHost(hostKey(u), t.host) && (strings.EqualFold(u.Scheme, t.scheme) || strings.EqualFold(u.Scheme, "https"))
}

// hostKey is u's host and port with the scheme's default port left out, so
// https://h and https://h:443 are one origin.
func hostKey(u *url.URL) string {
	if p := u.Port(); (p == "443" && strings.EqualFold(u.Scheme, "https")) || (p == "80" && strings.EqualFold(u.Scheme, "http")) {
		return strings.TrimSuffix(u.Host, ":"+p)
	}
	return u.Host
}

// isCredentialHeader reports whether a configured header may carry a credential;
// withholding any other, such as X-Client-Name, cannot explain a 401.
func isCredentialHeader(k string) bool {
	k = strings.ToLower(k)
	for _, part := range []string{"auth", "key", "token", "secret", "pass", "session", "sig", "cred"} {
		if strings.Contains(k, part) {
			return true
		}
	}
	return k == "cookie"
}

// sameHost reports whether two authorities name one server: ASCII letters fold
// as DNS folds them, every other byte must match, since letters such as σ and ς
// fold alike yet encode to different names. The port counts.
func sameHost(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		x, y := a[i], b[i]
		if 'A' <= x && x <= 'Z' {
			x += 'a' - 'A'
		}
		if 'A' <= y && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return true
}

// withBearer returns a copy of headers with the access token set, leaving the
// caller's map as configured.
func withBearer(headers map[string]string, token string) map[string]string {
	out := map[string]string{"Authorization": "Bearer " + token}
	for k, v := range headers {
		if !strings.EqualFold(k, "Authorization") { // another spelling would race this one onto the wire
			out[k] = v
		}
	}
	return out
}

// Helper functions
func envToSlice(env map[string]string) []string {
	var result []string
	for k, v := range env {
		result = append(result, fmt.Sprintf("%s=%s", k, v))
	}
	return result
}

// hasCredentialHeader reports whether the headers configure a non-empty value
// that may carry a credential, such as X-API-Key or Cookie.
func hasCredentialHeader(headers map[string]string) bool {
	for k, v := range headers {
		if isCredentialHeader(k) && strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

// hasAccessToken reports whether the headers configure an Authorization value in
// any spelling and scheme (Bearer, Basic, token): a configured credential wins
// over a stored or browser login.
func hasAccessToken(headers map[string]string) bool {
	for k, v := range headers {
		if !strings.EqualFold(k, "Authorization") {
			continue
		}
		v = strings.TrimSpace(v)
		// mcp-xray does not expand header placeholders, so an unexpanded ${env:…} or
		// {{TOKEN}} is not a credential and must not block a stored or browser login.
		if strings.Contains(v, "${") || strings.Contains(v, "{{") {
			continue
		}
		// A real Authorization is a scheme plus a non-empty credential ("Bearer x");
		// a bare scheme ("Bearer") carries nothing.
		if scheme, cred, ok := strings.Cut(v, " "); ok && scheme != "" && strings.TrimSpace(cred) != "" {
			return true
		}
	}
	return false
}
