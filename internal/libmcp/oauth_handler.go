package libmcp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// ErrDCRForbidden is returned when the server rejects Dynamic Client Registration with 403.
// Servers like Figma use pre-registered clients and do not support DCR.
var ErrDCRForbidden = errors.New("DCR not supported: 403 Forbidden")

const (
	ApplicationName    = "Traceforce-mcpxray"
	ApplicationVersion = "1.0.2"
	ProtocolVersion    = "2025-06-18"

	defaultRedirectHost = "127.0.0.1"
	defaultRedirectPort = 8765
	RedirectPath        = "/callback"
)

type OAuthConfig struct {
	MCPUrl         string
	httpClient     *http.Client
	ClientID       string // pre-registered client when server does not support DCR (e.g. Figma)
	ClientSecret   string
	ClientFromAuth bool   // ClientID came from Auth["CLIENT_ID"]: register first, use it only as a fallback
	RedirectURI    string // from config; when set, used as redirect_uri (e.g. cursor://...); when empty, default http://127.0.0.1:8765/callback

	probeUnauthorized bool   // the unauthenticated initialize returned 401: the server requires auth
	resource          string // RFC 8707 resource indicator: the PRM's canonical resource once discovered
	omitResource      bool   // set after a server rejects the resource indicator with invalid_target
}

// resourceIndicator is the RFC 8707 resource value sent to the authorization and
// token endpoints, or "" to send none: the PRM's canonical resource when the
// server advertises one (some, such as Semgrep, validate it strictly and reject
// the raw URL with invalid_target), otherwise the configured MCP URL. It is empty
// once a server has refused the indicator, since not every server supports one.
func (o *OAuthConfig) resourceIndicator() string {
	switch {
	case o.omitResource:
		return ""
	case o.resource != "":
		return o.resource
	default:
		return o.MCPUrl
	}
}

// canonicalResource returns the PRM's resource only when it is https and on the
// MCP server's own site (RFC 9728 §3.3), so a server cannot steer the token's
// audience to another host; otherwise "", which falls back to the configured URL.
func (o *OAuthConfig) canonicalResource(prmResource string) string {
	if prmResource == "" {
		return ""
	}
	r, err1 := url.Parse(prmResource)
	m, err2 := url.Parse(o.MCPUrl)
	if err1 != nil || err2 != nil || !strings.EqualFold(r.Scheme, "https") || site(r.Hostname()) != site(m.Hostname()) {
		return ""
	}
	return prmResource
}

func NewOAuthConfig(mcpUrl string, clientID, clientSecret string, redirectURI string) *OAuthConfig {
	return &OAuthConfig{
		MCPUrl:       mcpUrl,
		httpClient:   &http.Client{Timeout: 60 * time.Second, Transport: &headerTransport{base: http.DefaultTransport}},
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURI:  redirectURI,
	}
}

func (o *OAuthConfig) redirectURI() string {
	if o.RedirectURI != "" {
		return o.RedirectURI
	}
	return fmt.Sprintf("http://%s:%d%s", defaultRedirectHost, defaultRedirectPort, RedirectPath)
}

// useLocalRedirectServer returns true if we can receive the OAuth callback on a local HTTP server.
// When redirect_uri is a custom scheme (e.g. cursor://), the callback goes to the OS/IDE, not to us.
func (o *OAuthConfig) useLocalRedirectServer() bool {
	uri := o.redirectURI()
	return strings.HasPrefix(uri, "http://") || strings.HasPrefix(uri, "https://")
}

type PRM struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ClientID               string   `json:"client_id,omitempty"`
	ClientSecret           string   `json:"client_secret,omitempty"`
}

type ASMetadata struct {
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	RegistrationEndpoint  string   `json:"registration_endpoint"`
	ScopesSupported       []string `json:"scopes_supported"`
}

type DCRResponse struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
}

// OauthDiscovery runs the browser login and returns the access token, plus the
// credential to log in again without a browser when a refresh token was issued.
func (o *OAuthConfig) OauthDiscovery() (string, *Credential, error) {
	fmt.Println("1) Discovering Protected Resource Metadata (PRM)…")
	prm, err := o.DiscoverPRM()
	if err != nil {
		return "", nil, err
	}
	o.resource = o.canonicalResource(prm.Resource) // the server's canonical resource, if it is its own

	fmt.Println("2) Discovering Authorization Server Metadata…")
	asmd, err := o.DiscoverASMetadata(prm)
	if err != nil {
		return "", nil, err
	}

	scopeStr := strings.Join(loginScopes(prm, asmd), " ")

	clientID, clientSecret, err := o.selectClient(asmd, prm)
	if err != nil {
		return "", nil, err
	}

	// A server that refuses the RFC 8707 resource indicator answers invalid_target
	// before login; retry once without it, since not every server accepts one.
	var verifier, code string
	for attempt := 0; ; attempt++ {
		var challenge string
		verifier, challenge = makePKCE()
		state := randB64URL(16)
		authURL := o.buildAuthURL(asmd.AuthorizationEndpoint, clientID, scopeStr, challenge, state)

		if !o.useLocalRedirectServer() {
			fmt.Println("4) Redirect URI is a custom scheme (e.g. cursor://); callback will go to Cursor.")
			fmt.Println("5) Opening browser for login/consent…")
			fmt.Println("   If it doesn't open, paste this URL into your browser:")
			fmt.Println(authURL)
			openBrowser(authURL)
			return "", nil, fmt.Errorf("redirect_uri is set to %s; complete authorization in Cursor, then Cursor will store the token", o.redirectURI())
		}

		fmt.Println("4) Starting local redirect server…")
		codeCh := make(chan string, 1)
		errCh := make(chan string, 1)
		shutdownServer, err := startRedirectServer(codeCh, errCh, defaultRedirectHost, defaultRedirectPort, state)
		if err != nil {
			return "", nil, err // never open the browser: whatever holds the port would receive the code
		}

		fmt.Println("5) Opening browser for login/consent…")
		fmt.Println("   If it doesn't open, paste this URL into your browser:")
		fmt.Println(authURL)
		openBrowser(authURL)

		// Wait for callback (no background promises; we block right here)
		select {
		case code = <-codeCh:
			shutdownServer()
		case e := <-errCh:
			shutdownServer()
			if attempt == 0 && e == "invalid_target" && !o.omitResource {
				fmt.Println("   Server rejected the resource indicator; retrying without it…")
				o.omitResource = true
				continue
			}
			return "", nil, fmt.Errorf("OAuth error: %s", e)
		case <-time.After(3 * time.Minute):
			shutdownServer()
			return "", nil, errors.New("timed out waiting for OAuth callback")
		}
		break
	}

	fmt.Println("6) Exchanging code for tokens…")
	tok, tokenEP, err := o.exchangeCode(asmd.TokenEndpoint, clientID, clientSecret, code, verifier)
	if err != nil {
		return "", nil, err
	}
	fmt.Println("Access token acquired")

	var cred *Credential
	if tok.RefreshToken != "" { // newHTTPClient stores it only if keepable: https on the server's site
		cred = &Credential{TokenEndpoint: tokenEP, ClientID: clientID, ClientSecret: clientSecret, RefreshToken: tok.RefreshToken, Resource: o.resourceIndicator()}
	}
	return tok.AccessToken, cred, nil
}

// ---------- OAuth discovery ----------

func (o *OAuthConfig) DiscoverPRM() (*PRM, error) {
	// Send initialize without auth to trigger 401
	initPayload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities":    map[string]any{},
			"clientInfo": map[string]any{
				"name":    ApplicationName,
				"version": ApplicationVersion,
			},
		},
	}

	reqBody, _ := json.Marshal(initPayload)
	req, _ := http.NewRequest("POST", o.MCPUrl, strings.NewReader(string(reqBody)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", ProtocolVersion)

	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// Whether the server requires auth. The fallback to an anonymous connection on a
	// failed or declined login is keyed on this, not on how far the login got: a server
	// that answers anonymously yet publishes PRM must still fall back.
	o.probeUnauthorized = resp.StatusCode == http.StatusUnauthorized

	wwwAuth := resp.Header.Get("WWW-Authenticate")
	params := o.parseWWWAuthenticate(wwwAuth)
	rmURL := params["resource_metadata"]
	if rmURL == "" {
		// fallback per MCP spec: /.well-known/oauth-protected-resource
		rmURL = origin(o.MCPUrl) + "/.well-known/oauth-protected-resource"
	}

	rmResp, err := o.httpClient.Get(rmURL)
	if err != nil {
		return nil, err
	}
	defer rmResp.Body.Close()
	if rmResp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(rmResp.Body)
		return nil, fmt.Errorf("PRM fetch failed: %s %s", rmResp.Status, string(b))
	}

	var prm PRM
	if err := json.NewDecoder(rmResp.Body).Decode(&prm); err != nil {
		return nil, err
	}
	return &prm, nil
}

func (o *OAuthConfig) DiscoverASMetadata(prm *PRM) (*ASMetadata, error) {
	authBase := origin(o.MCPUrl)
	if len(prm.AuthorizationServers) > 0 {
		authBase = strings.TrimRight(prm.AuthorizationServers[0], "/")
	}

	const wellKnown = "/.well-known/oauth-authorization-server"
	// RFC 8414 3.1: an issuer with a path (https://github.com/login/oauth) puts the
	// well-known segment before the path. Anything but real metadata there falls through.
	if u, err := url.Parse(authBase); err == nil && u.Path != "" {
		if r, err := o.httpClient.Get(origin(authBase) + wellKnown + u.EscapedPath()); err == nil {
			var asmd ASMetadata
			ok := r.StatusCode/100 == 2 && json.NewDecoder(r.Body).Decode(&asmd) == nil && asmd.TokenEndpoint != ""
			r.Body.Close()
			if ok {
				return &asmd, nil
			}
		}
	}

	mdURL := authBase + wellKnown
	resp, err := o.httpClient.Get(mdURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		// fallback endpoints (MCP authorization spec)
		return &ASMetadata{
			AuthorizationEndpoint: authBase + "/authorize",
			TokenEndpoint:         authBase + "/token",
			RegistrationEndpoint:  authBase + "/register",
			ScopesSupported:       prm.ScopesSupported,
		}, nil
	}

	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("AS metadata fetch failed: %s %s", resp.Status, string(b))
	}

	var asmd ASMetadata
	if err := json.NewDecoder(resp.Body).Decode(&asmd); err != nil {
		return nil, err
	}
	return &asmd, nil
}

// loginScopes asks for the resource's own scopes (PRM), as the MCP spec says; an
// authorization server's list can name scopes it refuses for this client (Context7).
func loginScopes(prm *PRM, asmd *ASMetadata) []string {
	if len(prm.ScopesSupported) > 0 {
		return prm.ScopesSupported
	}
	if len(asmd.ScopesSupported) > 0 {
		return asmd.ScopesSupported
	}
	return []string{"openid", "email", "profile"}
}

// selectClient uses an explicit oauth_client_id without registering. Otherwise it
// registers, falling back to an Auth CLIENT_ID on any failure, else PRM's on a 403.
func (o *OAuthConfig) selectClient(asmd *ASMetadata, prm *PRM) (string, string, error) {
	if o.ClientID != "" && !o.ClientFromAuth {
		fmt.Println("3) Using pre-registered client_id from config")
		return o.ClientID, o.ClientSecret, nil
	}
	fmt.Println("3) Dynamic Client Registration (public client)…")
	dcr, err := o.DynamicClientRegister(asmd)
	if err == nil && dcr.ClientID == "" {
		err = errors.New("DCR failed: empty client_id")
	}
	switch {
	case err == nil:
		fmt.Println("   client_id =", dcr.ClientID)
		return dcr.ClientID, dcr.ClientSecret, nil
	case o.ClientID != "":
		fmt.Println("   Using pre-registered client_id from config")
		return o.ClientID, o.ClientSecret, nil
	case errors.Is(err, ErrDCRForbidden) && prm.ClientID != "": // e.g. Figma
		fmt.Println("   Using client_id from Protected Resource Metadata")
		return prm.ClientID, prm.ClientSecret, nil
	}
	return "", "", err
}

func (o *OAuthConfig) DynamicClientRegister(asmd *ASMetadata) (*DCRResponse, error) {
	regEP := asmd.RegistrationEndpoint
	if regEP == "" {
		regEP = origin(o.MCPUrl) + "/register"
	}

	payload := map[string]any{
		"client_name":                ApplicationName,
		"redirect_uris":              []string{o.redirectURI()},
		"response_types":             []string{"code"},
		"grant_types":                []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_method": "none", // public client
	}

	b, _ := json.Marshal(payload)
	resp, err := o.httpClient.Post(regEP, "application/json", strings.NewReader(string(b)))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode/100 != 2 {
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound {
			// 403 = server rejects DCR; 404 = registration endpoint does not exist (e.g. Slack)
			return nil, ErrDCRForbidden
		}
		return nil, fmt.Errorf("DCR failed: %s %s", resp.Status, string(body))
	}

	var dcr DCRResponse
	if err := json.NewDecoder(resp.Body).Decode(&dcr); err != nil {
		return nil, err
	}
	return &dcr, nil
}

// ---------- OAuth browser + PKCE ----------

func makePKCE() (verifier, challenge string) {
	verifier = randB64URL(32)
	sum := sha256.Sum256([]byte(verifier))
	challenge = b64url(sum[:])
	return
}

func (o *OAuthConfig) buildAuthURL(authEP, clientID, scope, codeChallenge, state string) string {
	u, _ := url.Parse(authEP)
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", o.redirectURI())
	q.Set("scope", scope)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	// MCP recommends an RFC 8707 resource indicator, but not every server accepts one.
	if r := o.resourceIndicator(); r != "" {
		q.Set("resource", r)
	}

	u.RawQuery = q.Encode()
	return u.String()
}

// exchangeCode also returns the token endpoint that answered, after any redirect,
// since a refresh at the stored endpoint never follows one.
func (o *OAuthConfig) exchangeCode(tokenEP, clientID, clientSecret, code, codeVerifier string) (TokenResponse, string, error) {
	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("client_id", clientID)
	// A public client has no secret; an empty client_secret reads as a wrong one (401 invalid_client).
	if clientSecret != "" {
		data.Set("client_secret", clientSecret)
	}
	data.Set("code", code)
	data.Set("redirect_uri", o.redirectURI())
	data.Set("code_verifier", codeVerifier)
	if r := o.resourceIndicator(); r != "" {
		data.Set("resource", r)
	}

	// A malformed server-advertised token endpoint makes http.NewRequest return a nil
	// request; setting a header on it panicked the whole run after the user had already
	// consented. Report the parse failure instead.
	req, err := http.NewRequest("POST", tokenEP, strings.NewReader(data.Encode()))
	if err != nil {
		return TokenResponse{}, "", errors.New("token exchange failed: the token endpoint is not a valid URL")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json") // GitHub answers form-encoded without it

	// The client and its redirect policy are base's: the token endpoint is one the
	// server named, so refusing its redirects would protect nothing. Only a login
	// keepable allows is ever stored (newHTTPClient).
	resp, err := o.httpClient.Do(req)
	if err != nil {
		// Report nothing server-controlled: Go's error quotes the URL a redirect chose.
		return TokenResponse{}, "", errors.New("token exchange failed: the request to the token endpoint did not complete")
	}
	defer resp.Body.Close()
	tr, reason := readTokenReply(resp)
	// Read the reply like a refresh: an RFC 6749 error code is a refusal even when the
	// server also returns an access_token, so the exchange failure is reported, not hidden.
	if resp.StatusCode/100 != 2 || tr.AccessToken == "" || oauthErrorCodes[tr.Error] {
		return TokenResponse{}, "", fmt.Errorf("token exchange failed: %s", reason)
	}
	return tr.TokenResponse, resp.Request.URL.String(), nil
}

// callbackErrorCodes are the RFC 6749 section 4.1.2.1 authorization error codes,
// plus RFC 8707's invalid_target, which a server returns when it rejects the
// resource indicator; all are spec-defined and safe to surface.
var callbackErrorCodes = map[string]bool{"invalid_request": true, "unauthorized_client": true, "access_denied": true,
	"unsupported_response_type": true, "invalid_scope": true, "server_error": true, "temporarily_unavailable": true,
	"invalid_target": true}

func startRedirectServer(codeCh chan<- string, errCh chan<- string, host string, port int, state string) (func(), error) {
	// Only the first result counts; a later callback must not block the handler.
	send := func(ch chan<- string, v string) {
		select {
		case ch <- v:
		default:
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc(RedirectPath, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// A callback for a login this run did not start is ignored, never exchanged.
		if q.Get("state") != state {
			http.Error(w, "State mismatch", 400)
			return
		}
		if e := q.Get("error"); e != "" {
			if !callbackErrorCodes[e] { // the authorization server chose e: report only an RFC 6749 code
				e = "unrecognized_error"
			}
			send(errCh, e)
			http.Error(w, "OAuth failed, you can close this tab.", 400)
			return
		}
		code := q.Get("code")
		if code == "" {
			send(errCh, "missing_code")
			http.Error(w, "Missing code", 400)
			return
		}
		fmt.Fprintf(w, "<html><body><h3>%s MCP OAuth complete.</h3><p>You may close this tab.</p></body></html>", ApplicationName)
		send(codeCh, code)
	})

	addr := fmt.Sprintf("%s:%d", host, port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("redirect_listen_failed: %w", err)
	}
	srv := &http.Server{Handler: mux}

	// Start server in goroutine
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			send(errCh, fmt.Sprintf("redirect_server_error: %v", err)) // not an explicit close
		}
	}()

	// Return shutdown function
	return func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}, nil
}

// ---------- utilities ----------

func (o *OAuthConfig) parseWWWAuthenticate(h string) map[string]string {
	res := map[string]string{}
	if h == "" {
		return res
	}
	// strip "Bearer"
	h = strings.TrimSpace(h)
	if strings.HasPrefix(strings.ToLower(h), "bearer") {
		h = strings.TrimSpace(h[len("bearer"):])
	}
	re := regexp.MustCompile(`(\w+)=(".*?"|[^,]+)`)
	matches := re.FindAllStringSubmatch(h, -1)
	for _, m := range matches {
		k := m[1]
		v := strings.Trim(m[2], `"`)
		res[k] = v
	}
	return res
}

func origin(raw string) string {
	u, _ := url.Parse(raw)
	return u.Scheme + "://" + u.Host
}

func randB64URL(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b64url(b)
}

func b64url(b []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(b), "=")
}

func openBrowser(u string) {
	// best-effort; still prints URL for manual copy/paste
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default: // linux, etc.
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
	// don't wait; manual open already supported by printed URL
	_ = cmd.Process.Release()
	_ = context.Background()
}
