package mandra

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

type vector[T any] struct {
	Name, Token string
	Want        *T
}

type vectors struct {
	Issuer    string
	Audiences []string
	Client    string
	Nonce     string
	JWKS      json.RawMessage
	Tokens    []vector[struct {
		Subject, Client, Org, Project, Actor, Approval string
		Agent                                          bool
		Scopes                                         []string
		Details                                        []map[string]any
	}]
	OwnKey     struct{ Private, Public json.RawMessage } `json:"own_key"`
	Signouts   []vector[struct{ Person, Session string }]
	Identities []vector[struct {
		Subject, Session string
		Methods          []string
		SignedIn         int64 `json:"signed_in"`
	}]
	Webhooks struct {
		Secret   string
		Now      int64
		Messages []struct {
			Name, ID, Timestamp, Signature, Body string
			OK                                   bool
		}
	}
	PKCE           struct{ Verifier, Challenge string }
	Issuers, Paths struct{ Good, Bad []string }
}

func read(t testing.TB) (v vectors) {
	t.Helper()
	raw, err := os.ReadFile("../../spec/vectors.json")
	if err == nil {
		err = json.Unmarshal(raw, &v)
	}
	if err != nil {
		t.Fatal(err)
	}
	return v
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func answering(body []byte) *http.Client {
	return &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		_, _ = w.Write(body)
		return w.Result(), nil
	})}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestVectors(t *testing.T) {
	all, ctx := read(t), context.Background()
	v := must(NewVerifier(all.Issuer, all.Audiences...))
	v.UseClient(answering(all.JWKS))
	for _, x := range all.Tokens {
		c, err := v.Verify(ctx, x.Token)
		switch {
		case x.Want == nil && !errors.Is(err, ErrInvalid):
			t.Errorf("%s: %+v %v", x.Name, c, err)
		case x.Want != nil && err != nil:
			t.Errorf("%s: %v", x.Name, err)
		case x.Want != nil:
			w := x.Want
			actor := ""
			if c.Actor != nil {
				actor = c.Actor.Subject
			}
			if c.Subject != w.Subject || c.ClientID != w.Client || c.Org != w.Org || c.Project != w.Project || actor != w.Actor ||
				c.Approval != w.Approval || c.Agent() != w.Agent || fmt.Sprint(c.Scopes()) != fmt.Sprint(w.Scopes) || fmt.Sprint(c.Details) != fmt.Sprint(w.Details) {
				t.Errorf("%s: %+v, want %+v", x.Name, c, w)
			}
		}
	}
	for _, x := range all.Signouts {
		out, err := v.SignedOut(ctx, x.Token)
		if x.Want == nil && !errors.Is(err, ErrInvalid) || x.Want != nil && (err != nil || out.Person != x.Want.Person || out.Session != x.Want.Session) {
			t.Errorf("sign-out, %s: %+v %v", x.Name, out, err)
		}
	}
	app := must(NewApp(all.Issuer, all.Client, ""))
	app.UseClient(answering(all.JWKS))
	for _, x := range all.Identities {
		p, err := app.person(ctx, x.Token, &all.Nonce)
		if x.Want == nil && !errors.Is(err, ErrInvalid) ||
			x.Want != nil && (err != nil || p.ID != x.Want.Subject || p.Session != x.Want.Session || p.SignedIn.Unix() != x.Want.SignedIn || !reflect.DeepEqual(p.Methods, x.Want.Methods)) {
			t.Errorf("ID token, %s: %+v %v", x.Name, p, err)
		}
	}
	for _, x := range all.Webhooks.Messages {
		h := http.Header{}
		for name, value := range map[string]string{"webhook-id": x.ID, "webhook-timestamp": x.Timestamp, "webhook-signature": x.Signature} {
			h.Set(name, value)
		}
		e, err := readWebhook(all.Webhooks.Secret, h, []byte(x.Body), time.Unix(all.Webhooks.Now, 0))
		if x.OK && (err != nil || e.ID != "evt_1" || e.Type != "member.joined" || e.Data["name"] != "សុខា") || !x.OK && !errors.Is(err, ErrInvalid) {
			t.Errorf("webhook, %s: %+v %v", x.Name, e, err)
		}
	}
	if got := challengeOf(all.PKCE.Verifier); got != all.PKCE.Challenge {
		t.Errorf("PKCE: %s", got)
	}
	for _, issuer := range all.Issuers.Good {
		if _, err := NewVerifier(issuer, "app_1"); err != nil {
			t.Errorf("issuer %q: %v", issuer, err)
		}
	}
	for _, issuer := range all.Issuers.Bad {
		if _, err := NewVerifier(issuer, "app_1"); err == nil {
			t.Errorf("issuer %q passed", issuer)
		}
	}
	for _, path := range all.Paths.Good {
		if err := checkPath(path); err != nil {
			t.Errorf("path %q: %v", path, err)
		}
	}
	for _, path := range all.Paths.Bad {
		if checkPath(path) == nil {
			t.Errorf("path %q passed", path)
		}
	}
}

// signer and issuer are a Mandra whose answers a test decides.
type signer struct {
	id  string
	key *ecdsa.PrivateKey
}

func newSigner(id string) signer {
	return signer{id, must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))}
}

func (s signer) sign(claims map[string]any) string {
	made := must(jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: s.key, KeyID: s.id}}, nil))
	return must(jwt.Signed(made).Claims(claims).Serialize())
}

type issuer struct {
	*httptest.Server
	mu      sync.Mutex
	keys    []signer
	down    atomic.Bool
	fetches atomic.Int32 // of the keys
	calls   atomic.Int32 // of answer
	answer  func(w http.ResponseWriter, r *http.Request)
}

func newIssuer(t testing.TB, keys ...signer) *issuer {
	i := &issuer{keys: keys}
	i.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/jwks.json" {
			i.calls.Add(1)
			i.answer(w, r)
			return
		}
		i.fetches.Add(1)
		if i.down.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		i.mu.Lock()
		defer i.mu.Unlock()
		var set jose.JSONWebKeySet
		for _, k := range i.keys {
			set.Keys = append(set.Keys, jose.JSONWebKey{Key: k.key.Public(), KeyID: k.id, Use: "sig", Algorithm: "ES256"})
		}
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(i.Close)
	return i
}

func (i *issuer) claims(with map[string]any) map[string]any {
	c := map[string]any{
		"iss": i.URL, "aud": []string{"app_1"}, "sub": "usr_1", "org": "org_1", "scope": "openid orders.read",
		"token_use": "access", "exp": time.Now().Add(10 * time.Minute).Unix(),
	}
	for k, v := range with {
		c[k] = v
	}
	return c
}

func TestKeysFollowRotationWithoutBeingFlooded(t *testing.T) {
	first, second := newSigner("one"), newSigner("two")
	i := newIssuer(t, first)
	v := must(NewVerifier(i.URL, "app_1"))
	clock := time.Now()
	v.now = func() time.Time { return clock }
	verify := func(s signer) error {
		_, err := v.Verify(t.Context(), s.sign(i.claims(map[string]any{"exp": clock.Add(time.Minute).Unix()})))
		return err
	}
	if err := verify(first); err != nil {
		t.Fatal(err)
	}
	for range 50 {
		if err := verify(newSigner("made-up")); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	if n := i.fetches.Load(); n != 1 {
		t.Fatalf("%d fetches for made-up keys", n)
	}

	i.mu.Lock()
	i.keys = []signer{second}
	i.mu.Unlock()
	clock = clock.Add(fetchGap + time.Second)
	if err := verify(second); err != nil {
		t.Fatalf("a new key: %v", err)
	}
	if err := verify(first); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a withdrawn key: %v", err)
	}

	// Mandra away: known keys go on for a day, and then nothing is trusted.
	i.down.Store(true)
	clock = clock.Add(23 * time.Hour)
	if err := verify(second); err != nil {
		t.Fatalf("during an outage: %v", err)
	}
	for v.fetching.Load() {
		time.Sleep(time.Millisecond)
	}
	clock = clock.Add(2 * time.Hour)
	if err := verify(second); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a day later: %v", err)
	}
	i.down.Store(false)
	clock = clock.Add(fetchGap + time.Second)
	if err := verify(second); err != nil {
		t.Fatalf("back again: %v", err)
	}
}

func TestManyFirstRequestsMakeOneFetch(t *testing.T) {
	key := newSigner("one")
	i := newIssuer(t, key)
	v := must(NewVerifier(i.URL, "app_1"))
	token := key.sign(i.claims(nil))
	gone, cancel := context.WithCancel(t.Context())
	cancel() // the first caller has given up already
	var all sync.WaitGroup
	for n := range 50 {
		all.Go(func() {
			ctx := t.Context()
			if n == 0 {
				ctx = gone
			}
			if _, err := v.Verify(ctx, token); err != nil {
				t.Error(err)
			}
		})
	}
	all.Wait()
	if n := i.fetches.Load(); n != 1 {
		t.Errorf("%d fetches", n)
	}
}

func call(h http.Handler, path, auth string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", path, nil)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

var whoami = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte(From(r.Context()).Subject))
})

func TestRequire(t *testing.T) {
	key := newSigner("one")
	i := newIssuer(t, key)
	h := must(NewVerifier(i.URL, "app_1")).Require("orders.read")(whoami)
	good := "Bearer " + key.sign(i.claims(nil))
	for name, x := range map[string]struct {
		auth, challenge string
		status          int
	}{
		"good":              {good, "", 200},
		"in small letters":  {"bearer" + good[6:], "", 200},
		"none":              {"", "Bearer", 401},
		"another scheme":    {"Basic x", "Bearer", 401},
		"bad":               {"Bearer x", `Bearer error="invalid_token"`, 401},
		"without the scope": {"Bearer " + key.sign(i.claims(map[string]any{"scope": "openid orders.readonly"})), `Bearer error="insufficient_scope"`, 403},
	} {
		if w := call(h, "/", x.auth); w.Code != x.status || w.Header().Get("WWW-Authenticate") != x.challenge || x.status == 200 && w.Body.String() != "usr_1" {
			t.Errorf("%s: %d %v", name, w.Code, w.Header())
		}
	}
	i.down.Store(true)
	if w := call(must(NewVerifier(i.URL, "app_1")).Require()(whoami), "/", good); w.Code != 503 || w.Header().Get("Retry-After") == "" {
		t.Errorf("no keys = %d", w.Code)
	}
}

func TestATool(t *testing.T) {
	key := newSigner("one")
	i := newIssuer(t, key)
	const uri = "https://mcp.example.com/mcp"
	auth := must(NewTool(i.URL, uri, "tickets.read", "tickets.write"))
	mux := http.NewServeMux()
	mux.Handle(auth.Metadata())
	mux.Handle("/mcp", auth.Require("tickets.read")(whoami))
	token := func(aud, scope string) string {
		return "Bearer " + key.sign(i.claims(map[string]any{"aud": aud, "scope": scope}))
	}
	where := `resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp", scope="tickets.read"`
	for name, x := range map[string]struct {
		auth, challenge string
		status          int
	}{
		"a good token":           {token(uri, "tickets.read"), "", 200},
		"none":                   {"", "Bearer " + where, 401},
		"one for another tool":   {token("https://other.example.com/mcp", "tickets.read"), `Bearer error="invalid_token", ` + where, 401},
		"one that lacks a scope": {token(uri, "tickets.write"), `Bearer error="insufficient_scope", ` + where, 403},
	} {
		if w := call(mux, "/mcp", x.auth); w.Code != x.status || w.Header().Get("WWW-Authenticate") != x.challenge {
			t.Errorf("%s: %d %s", name, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
	want := `{"resource":"` + uri + `","authorization_servers":["` + i.URL + `"],"scopes_supported":["tickets.read","tickets.write"],"bearer_methods_supported":["header"]}`
	if w := call(mux, "/.well-known/oauth-protected-resource/mcp", ""); w.Body.String() != want {
		t.Errorf("metadata: %s", w.Body)
	}
	if path, _ := must(NewTool(i.URL, "https://mcp.example.com/")).Metadata(); path != "/.well-known/oauth-protected-resource" {
		t.Errorf("at the root: %s", path)
	}
}

func TestOnSignOut(t *testing.T) {
	key := newSigner("one")
	i := newIssuer(t, key)
	good := key.sign(i.claims(map[string]any{"token_use": nil, "sid": "ses_1", "events": map[string]any{signOutEvent: map[string]any{}}}))
	var ended []SignOut
	var broken error
	handler := must(NewVerifier(i.URL, "app_1")).OnSignOut(func(_ context.Context, out SignOut) error {
		ended = append(ended, out)
		return broken
	})
	send := func(method, token string) int {
		r := httptest.NewRequest(method, "/out", strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	if a, b, c := send("GET", good), send("POST", ""), send("POST", key.sign(i.claims(nil))); a != 405 || b != 400 || c != 400 || len(ended) != 0 {
		t.Errorf("%d %d %d %v", a, b, c, ended)
	}
	if got := send("POST", good); got != 204 || len(ended) != 1 || ended[0] != (SignOut{"usr_1", "ses_1"}) {
		t.Errorf("%d %v", got, ended)
	}
	broken = errors.New("no database")
	if got := send("POST", good); got != 500 {
		t.Errorf("not saved: %d", got) // so that Mandra tries again
	}
}

func BenchmarkVerify(b *testing.B) {
	key := newSigner("one")
	i := newIssuer(b, key)
	v := must(NewVerifier(i.URL, "app_1"))
	token := key.sign(i.claims(nil))
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := v.Verify(b.Context(), token); err != nil {
				b.Fatal(err)
			}
		}
	})
}
