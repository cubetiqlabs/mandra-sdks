// Package mandra signs people in with Mandra, checks its tokens, and calls it
// from a Go server.
//
//	auth, err := mandra.NewVerifier("https://id.example.com", "app_...", "prj_...")
//	mux.Handle("GET /orders", auth.Require("orders.read")(orders))
//
// Tokens are verified here, against Mandra's published keys, so a request costs
// no call to Mandra. The price is that a revoked sign-in ends when its access
// token does, at most ten minutes later.
package mandra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	leeway       = 30 * time.Second
	refreshAfter = time.Hour        // look for new and withdrawn keys this often
	keysLast     = 24 * time.Hour   // and stop trusting keys not confirmed for this long
	fetchGap     = 10 * time.Second // between fetches, whatever tokens turn up
	maxToken     = 16 << 10
	accessType   = "at+jwt" // RFC 9068
	signOutEvent = "http://schemas.openid.net/event/backchannel-logout"
	metadataPath = "/.well-known/oauth-protected-resource"
)

// Claims is who is calling, and what they may do.
type Claims struct {
	// Subject is a person (usr_...) or a service account (sa_...). With an
	// Actor, it is the person that an agent acts for.
	Subject string `json:"sub"`
	// ClientID is the app that got the token.
	ClientID  string           `json:"client_id"`
	Org       string           `json:"org"`
	Project   string           `json:"project"`
	Scope     string           `json:"scope"`
	Audience  jwt.Audience     `json:"aud"`
	Issuer    string           `json:"iss"`
	Expiry    *jwt.NumericDate `json:"exp"`
	NotBefore *jwt.NumericDate `json:"nbf"`
	TokenUse  string           `json:"token_use"`
	// Profile is "ai_agent" for an agent, and empty for everybody else.
	Profile string `json:"sub_profile"`
	// Actor is who acts for the subject; nil when they act themselves.
	Actor *Actor `json:"act"`
	// Approval names the person's yes to one action; empty when they were not
	// asked. Details is that action, as they saw it: do that and no more.
	Approval string           `json:"approval"`
	Details  []map[string]any `json:"authorization_details"`
}

// Actor is an agent acting for a person.
type Actor struct {
	Subject string `json:"sub"`
	Profile string `json:"sub_profile"`
}

// Agent reports whether the caller is an AI agent, for itself or for a person.
func (c *Claims) Agent() bool { return c.Profile == "ai_agent" || c.Actor != nil }

// Scopes is Scope as a list.
func (c *Claims) Scopes() []string { return strings.Fields(c.Scope) }

// Has reports whether the token carries every one of scopes.
func (c *Claims) Has(scopes ...string) bool {
	held := c.Scopes()
	return !slices.ContainsFunc(scopes, func(s string) bool { return !slices.Contains(held, s) })
}

// Verifier checks tokens from one Mandra. Make one and share it.
type Verifier struct {
	remote
	audiences []string
	tool      *tool
	now       func() time.Time

	keys     atomic.Pointer[keySet]
	mu       sync.Mutex // held while fetching
	tried    time.Time
	fetching atomic.Bool
}

type keySet struct {
	byID map[string]jose.JSONWebKey
	at   time.Time
}

// NewVerifier accepts tokens issued by issuer (Mandra's public address) for any
// of audiences: your app's id for people, your project's id for service
// accounts. At least one is needed, since every app's tokens would pass
// otherwise.
func NewVerifier(issuer string, audiences ...string) (*Verifier, error) {
	if len(audiences) == 0 || slices.Contains(audiences, "") {
		return nil, errors.New("mandra: name the audiences to accept")
	}
	m, err := newRemote(issuer)
	if err != nil {
		return nil, err
	}
	return &Verifier{remote: m, audiences: slices.Clone(audiences), now: time.Now}, nil
}

// UseClient makes calls with a client of your own, for a proxy or a private
// certificate authority. Call it before anything else.
func (v *Verifier) UseClient(c *http.Client) { v.client = direct(c) }

// tool is what an MCP client is told about this server.
type tool struct {
	URI     string   `json:"resource"`
	Issuers []string `json:"authorization_servers"`
	Scopes  []string `json:"scopes_supported,omitempty"`
	Methods []string `json:"bearer_methods_supported"`
	at      *url.URL // the address of all this
}

// NewTool accepts tokens for one tool, such as an MCP server. uri is its
// address as the console has it, and scopes are all of its permissions. What
// Require answers then tells the client where to sign in, once Metadata is
// served as well:
//
//	auth, err := mandra.NewTool("https://id.example.com", "https://mcp.example.com/mcp", "tickets.read")
//	mux.Handle(auth.Metadata())
//	mux.Handle("/mcp", auth.Require("tickets.read")(server))
func NewTool(issuer, uri string, scopes ...string) (*Verifier, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || strings.ContainsAny(uri, "?#") {
		return nil, errors.New("mandra: the tool needs its complete address, without a query")
	}
	if u.Path == "/" {
		u.Path = ""
	}
	v, err := NewVerifier(issuer, u.String())
	if err != nil {
		return nil, err
	}
	at := *u
	at.Path, at.RawPath = metadataPath+u.Path, ""
	v.tool = &tool{URI: u.String(), Issuers: []string{v.issuer}, Scopes: scopes, Methods: []string{"header"}, at: &at}
	return v, nil
}

// Metadata is where a client learns who signs people in to this tool
// (RFC 9728), and the path to serve that at. It panics on a Verifier that
// NewTool did not make.
func (v *Verifier) Metadata() (path string, handler http.Handler) {
	if v.tool == nil {
		panic("mandra: Metadata is for a tool, see NewTool")
	}
	body, _ := json.Marshal(v.tool)
	return v.tool.at.Path, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*") // some clients are web pages
		w.Header().Set("Cache-Control", "max-age=3600")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	})
}

// challenge says what is missing, and for a tool where to get it.
func (v *Verifier) challenge(code string, scopes []string) string {
	var parts []string
	if code != "" {
		parts = append(parts, `error="`+code+`"`)
	}
	if v.tool != nil {
		parts = append(parts, `resource_metadata="`+v.tool.at.String()+`"`)
		if len(scopes) > 0 {
			parts = append(parts, `scope="`+strings.Join(scopes, " ")+`"`)
		}
	}
	return strings.TrimSpace("Bearer " + strings.Join(parts, ", "))
}

// Verify checks a token's signature, issuer, audience, dates and purpose. An
// error wraps ErrInvalid (answer 401) or ErrUnavailable (answer 503).
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	var c Claims
	typ, err := v.open(ctx, token, &c)
	if err != nil {
		return nil, err
	}
	switch {
	case typ != accessType && (typ != "" && typ != "jwt" || c.TokenUse != "access"):
		// An ID token has the same issuer, key and audience.
		return nil, refuse("not an access token")
	case c.Subject == "":
		return nil, refuse("no subject")
	}
	return &c, nil
}

// open reads a token into claims once its signature, issuer, audience and
// dates are right. What the token is for is left to the caller.
func (v *Verifier) open(ctx context.Context, token string, claims any) (typ string, err error) {
	if len(token) > maxToken {
		return "", refuse("the token is too long")
	}
	parsed, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(parsed.Headers) != 1 || strings.ContainsAny(token, " \t\r\n") {
		return "", refuse("not an ES256 token")
	}
	key, err := v.key(ctx, parsed.Headers[0].KeyID)
	if err != nil {
		return "", err
	}
	var c jwt.Claims
	if err := parsed.Claims(key.Key, &c, claims); err != nil {
		return "", refuse("bad signature or claims")
	}
	now := v.now()
	switch {
	case c.Issuer != v.issuer:
		return "", refuse("another issuer")
	case !slices.ContainsFunc(v.audiences, c.Audience.Contains):
		return "", refuse("another audience")
	case c.Expiry == nil || now.After(c.Expiry.Time().Add(leeway)):
		return "", refuse("expired")
	case c.NotBefore != nil && now.Before(c.NotBefore.Time().Add(-leeway)):
		return "", refuse("not valid yet")
	}
	typ, _ = parsed.Headers[0].ExtraHeaders[jose.HeaderType].(string)
	return strings.TrimPrefix(strings.ToLower(typ), "application/"), nil
}

// SignOut is who signed out, and of which sign-in.
type SignOut struct {
	Person string
	// Session is the sid of the ID token that your own session began with.
	Session string
}

// SignedOut reads the logout_token that Mandra posts to an app's sign-out
// address (OpenID Connect Back-Channel Logout).
func (v *Verifier) SignedOut(ctx context.Context, logoutToken string) (*SignOut, error) {
	var c struct {
		Subject string                     `json:"sub"`
		Session string                     `json:"sid"`
		Nonce   *json.RawMessage           `json:"nonce"`
		Events  map[string]json.RawMessage `json:"events"`
	}
	typ, err := v.open(ctx, logoutToken, &c)
	if err != nil {
		return nil, err
	}
	if _, event := c.Events[signOutEvent]; !event || typ == accessType || c.Nonce != nil || c.Subject == "" || c.Session == "" {
		return nil, refuse("not a logout token")
	}
	return &SignOut{c.Subject, c.Session}, nil
}

// OnSignOut answers Mandra when somebody signs out. Put it at the app's
// sign-out address. end must end your own session that began with an ID token
// whose sid is out.Session; ending one that is gone is no error. When end
// fails, Mandra tries again later.
func (v *Verifier) OnSignOut(end func(ctx context.Context, out SignOut) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			deny(w, http.StatusMethodNotAllowed, "")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		out, err := v.SignedOut(r.Context(), r.PostFormValue("logout_token"))
		switch {
		case errors.Is(err, ErrUnavailable):
			deny(w, http.StatusServiceUnavailable, "")
		case err != nil:
			deny(w, http.StatusBadRequest, "")
		case end(r.Context(), *out) != nil:
			deny(w, http.StatusInternalServerError, "")
		default:
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusNoContent)
		}
	})
}

// key finds a signing key by id. One that is not known yet may be new, so it
// is looked for once; made-up ids cannot cause more than a fetch per fetchGap.
func (v *Verifier) key(ctx context.Context, id string) (jose.JSONWebKey, error) {
	if id == "" {
		return jose.JSONWebKey{}, refuse("no key id")
	}
	set := v.keys.Load()
	if set != nil && v.now().Sub(set.at) < keysLast {
		if key, ok := set.byID[id]; ok {
			if v.now().Sub(set.at) > refreshAfter && v.fetching.CompareAndSwap(false, true) {
				go func() {
					defer v.fetching.Store(false)
					_ = v.fetch(context.WithoutCancel(ctx), set)
				}()
			}
			return key, nil
		}
	}
	// One caller that gives up must not fail the others who wait for the fetch.
	err := v.fetch(context.WithoutCancel(ctx), set)
	set = v.keys.Load()
	if set == nil || v.now().Sub(set.at) >= keysLast {
		if err == nil {
			err = errors.New("the keys are too old")
		}
		return jose.JSONWebKey{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if key, ok := set.byID[id]; ok {
		return key, nil
	}
	return jose.JSONWebKey{}, refuse("unknown key")
}

// fetch replaces the keys, unless somebody did since the caller read old.
func (v *Verifier) fetch(ctx context.Context, old *keySet) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys.Load() != old {
		return nil
	}
	if v.now().Sub(v.tried) < fetchGap {
		return errors.New("tried a moment ago")
	}
	v.tried = v.now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.issuer+"/.well-known/jwks.json", nil)
	if err != nil {
		return err
	}
	status, body, err := v.send(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("the key endpoint answered %d", status)
	}
	var answer struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return err
	}
	set := &keySet{byID: map[string]jose.JSONWebKey{}, at: v.now()}
	for _, raw := range answer.Keys {
		var k jose.JSONWebKey
		// A kind of key that is not known here is for somebody else.
		if k.UnmarshalJSON(raw) == nil && k.KeyID != "" && k.Use == "sig" && k.Algorithm == string(jose.ES256) && k.Valid() && k.IsPublic() {
			set.byID[k.KeyID] = k
		}
	}
	if len(set.byID) == 0 {
		return errors.New("the key endpoint returned no keys")
	}
	v.keys.Store(set)
	return nil
}

type contextKey struct{}

// From returns the caller Require let through, or nil outside it.
func From(ctx context.Context) *Claims {
	c, _ := ctx.Value(contextKey{}).(*Claims)
	return c
}

// Require lets a request through when it carries a good token with every one of
// scopes, and answers 401, 403 or 503 otherwise (RFC 6750).
func (v *Verifier) Require(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
			if !strings.EqualFold(scheme, "Bearer") || token == "" {
				deny(w, http.StatusUnauthorized, v.challenge("", scopes))
				return
			}
			c, err := v.Verify(r.Context(), token)
			switch {
			case errors.Is(err, ErrUnavailable):
				w.Header().Set("Retry-After", "10")
				deny(w, http.StatusServiceUnavailable, "")
			case err != nil:
				deny(w, http.StatusUnauthorized, v.challenge("invalid_token", scopes))
			case !c.Has(scopes...):
				deny(w, http.StatusForbidden, v.challenge("insufficient_scope", scopes))
			default:
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKey{}, c)))
			}
		})
	}
}

func deny(w http.ResponseWriter, status int, challenge string) {
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, http.StatusText(status), status)
}
