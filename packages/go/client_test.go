package mandra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

func answer(w http.ResponseWriter, status int, body any) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

type M = map[string]any

func TestSignIn(t *testing.T) {
	key := newSigner("one")
	i := newIssuer(t, key)
	app := must(NewApp(i.URL+"/", "app_1", "s3cret/+"))
	const back = "https://shop.example.com/callback"
	flow := must(app.SignIn(SignIn{RedirectURI: back, Prompt: "login", MaxAge: time.Hour, LoginHint: "sokha@example.com"}))
	at := must(url.Parse(flow.URL))
	q := at.Query()
	for name, want := range map[string]string{
		"response_type": "code", "client_id": "app_1", "redirect_uri": back, "scope": "openid profile email", "state": flow.State, "nonce": flow.Nonce,
		"code_challenge": challengeOf(flow.Verifier), "code_challenge_method": "S256", "prompt": "login", "max_age": "3600", "login_hint": "sokha@example.com",
	} {
		if q.Get(name) != want {
			t.Errorf("%s = %q", name, q.Get(name))
		}
	}
	if at.Path != "/oauth2/authorize" || strings.Contains(flow.URL, flow.Verifier) || len(flow.State) != 43 || q.Has("resource") {
		t.Errorf("%s", flow.URL)
	}
	// It survives being kept as JSON.
	var kept Flow
	if err := json.Unmarshal(must(json.Marshal(flow)), &kept); err != nil {
		t.Fatal(err)
	}

	signedIn := time.Now()
	id := func(with M) string {
		c := M{"iss": i.URL, "aud": "app_1", "sub": "usr_1", "sid": "ses_1", "nonce": flow.Nonce, "auth_time": signedIn.Unix(), "amr": []string{"mfa"}, "exp": time.Now().Add(time.Minute).Unix()}
		for k, v := range with {
			c[k] = v
		}
		return key.sign(c)
	}
	token := id(nil)
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		user, pass, _ := r.BasicAuth()
		if r.URL.Path != "/oauth2/token" || user != "app_1" || pass != url.QueryEscape("s3cret/+") || r.PostForm.Get("code_verifier") != flow.Verifier ||
			r.PostForm.Get("redirect_uri") != back || r.PostForm.Get("code") != "c0de" || r.PostForm.Has("resource") || r.PostForm.Has("client_secret") {
			answer(w, 400, M{"error": "invalid_grant", "error_description": "no"})
			return
		}
		answer(w, 200, M{"access_token": "at", "refresh_token": "rt", "id_token": token, "token_type": "Bearer", "expires_in": 600, "scope": "openid"})
	}
	good := url.Values{"code": {"c0de"}, "state": {flow.State}, "iss": {i.URL}}
	got, err := app.Finish(t.Context(), &kept, good)
	if err != nil || got.AccessToken != "at" || got.RefreshToken != "rt" || got.Person.ID != "usr_1" || got.Person.Session != "ses_1" || fmt.Sprint(got.Scopes) != "[openid]" || time.Until(got.Expires) < 9*time.Minute {
		t.Fatalf("%+v %v", got, err)
	}

	calls := i.calls.Load()
	for name, change := range map[string]url.Values{
		"another state":     {"state": {"x"}},
		"no state":          {"state": nil},
		"two states":        {"state": {flow.State, "x"}},
		"another issuer":    {"iss": {"https://evil.example"}},
		"no issuer":         {"iss": nil},
		"no code":           {"code": nil},
		"an error, unasked": {"error": {"access_denied"}, "state": {"x"}},
	} {
		query := url.Values{}
		for k, v := range good {
			query[k] = v
		}
		for k, v := range change {
			query[k] = v
		}
		if _, err := app.Finish(t.Context(), flow, query); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := app.Finish(t.Context(), nil, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("no flow: %v", err)
	}
	if _, err := app.Finish(t.Context(), flow, url.Values{"state": {flow.State}, "error": {"access_denied"}}); !IsCode(err, "access_denied") || errors.Is(err, ErrUnavailable) {
		t.Errorf("the person said no: %v", err)
	}
	if i.calls.Load() != calls {
		t.Error("a bad answer was sent on to Mandra")
	}
	for name, with := range map[string]M{"another nonce": {"nonce": "x"}, "too old": {"auth_time": signedIn.Add(-2 * time.Hour).Unix()}} {
		token = id(with)
		if _, err := app.Finish(t.Context(), flow, good); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	token = ""
	if _, err := app.Finish(t.Context(), flow, good); !errors.Is(err, ErrInvalid) {
		t.Errorf("no ID token: %v", err)
	}
	if s := fmt.Sprintf("%v %+v %#v", app, app, app); strings.Contains(s, "s3cret") {
		t.Errorf("the secret shows: %s", s)
	}
}

func TestOtherCallsOfAnApp(t *testing.T) {
	i := newIssuer(t)
	app := must(NewApp(i.URL, "app_1", ""))
	var form url.Values
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		switch r.URL.Path {
		case "/oauth2/token":
			answer(w, 200, M{"access_token": "at2", "refresh_token": "rt2", "token_type": "Bearer", "expires_in": 600})
		case "/oauth2/revoke":
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer at" {
				answer(w, 401, M{"error": "invalid_token"})
				return
			}
			answer(w, 200, M{"sub": "usr_1", "name": "Sokha", "groups": []string{"Sales"}})
		}
	}
	if got, err := app.Refresh(t.Context(), "rt"); err != nil || got.RefreshToken != "rt2" || form.Get("client_id") != "app_1" || form.Get("refresh_token") != "rt" || got.Person != nil {
		t.Errorf("Refresh: %+v %v %v", got, err, form)
	}
	if err := app.Revoke(t.Context(), "rt"); err != nil || form.Get("token") != "rt" {
		t.Errorf("Revoke: %v %v", err, form)
	}
	if u, err := app.UserInfo(t.Context(), "at", "usr_1"); err != nil || u.Name != "Sokha" || u.Groups[0] != "Sales" {
		t.Errorf("UserInfo: %+v %v", u, err)
	}
	if _, err := app.UserInfo(t.Context(), "at", "usr_2"); !errors.Is(err, ErrInvalid) {
		t.Errorf("somebody else's: %v", err)
	}
	if _, err := app.UserInfo(t.Context(), "old", "usr_1"); !IsCode(err, "invalid_token") {
		t.Errorf("an old token: %v", err)
	}
	if _, err := app.Introspect(t.Context(), "at"); err == nil {
		t.Error("introspection without a secret")
	}
	if got := app.SignOutURL("idt", "https://shop.example.com/"); got != i.URL+"/oauth2/logout?client_id=app_1&id_token_hint=idt&post_logout_redirect_uri=https%3A%2F%2Fshop.example.com%2F" {
		t.Error(got)
	}
}

func TestDeviceSignIn(t *testing.T) {
	second = time.Millisecond
	defer func() { second = time.Second }()
	key := newSigner("one")
	i := newIssuer(t, key)
	app := must(NewApp(i.URL, "app_1", ""))
	answers := []M{{"error": "authorization_pending"}, {"error": "slow_down"}, nil, {}}
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.URL.Path == "/oauth2/device_authorization" {
			if r.PostForm.Get("scope") != "openid profile email" || r.PostForm.Get("client_id") != "app_1" {
				t.Errorf("asked %v", r.PostForm)
			}
			answer(w, 200, M{"device_code": "dc", "user_code": "BCDF-GHJK", "verification_uri": i.URL + "/device", "verification_uri_complete": i.URL + "/device?user_code=BCDF-GHJK", "expires_in": 600, "interval": 5})
			return
		}
		if r.PostForm.Get("device_code") != "dc" || r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
			t.Errorf("polled %v", r.PostForm)
		}
		next := answers[0]
		answers = answers[1:]
		switch {
		case next == nil:
			w.WriteHeader(502)
		case next["error"] != nil:
			answer(w, 400, next)
		default:
			answer(w, 200, M{"access_token": "at", "token_type": "Bearer", "expires_in": 600, "scope": "openid", "id_token": key.sign(M{"iss": i.URL, "aud": "app_1", "sub": "usr_1", "sid": "ses_1", "exp": time.Now().Add(time.Minute).Unix()})})
		}
	}
	d, err := app.StartDevice(t.Context(), SignIn{})
	if err != nil || d.UserCode != "BCDF-GHJK" || d.Interval != 5*time.Second || !strings.HasSuffix(d.VerificationURIComplete, "BCDF-GHJK") {
		t.Fatalf("%+v %v", d, err)
	}
	if strings.Contains(string(must(json.Marshal(d))), `"dc"`) {
		t.Error("the device's secret is in its JSON")
	}
	if got, err := app.WaitDevice(t.Context(), d); err != nil || got.Person.ID != "usr_1" || len(answers) != 0 {
		t.Errorf("%+v %v", got, err)
	}
	answers = []M{{"error": "access_denied"}}
	if _, err := app.WaitDevice(t.Context(), d); !IsCode(err, "access_denied") {
		t.Errorf("no: %v", err)
	}
	d.Expires = time.Now().Add(-time.Second)
	if _, err := app.WaitDevice(t.Context(), d); !IsCode(err, "expired_token") {
		t.Errorf("too late: %v", err)
	}
	d.Expires, d.Interval = time.Now().Add(time.Hour), time.Hour*1000
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := app.WaitDevice(ctx, d); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("given up: %v", err)
	}
}

func TestMachineKeepsItsToken(t *testing.T) {
	i := newIssuer(t)
	m := must(NewMachine(i.URL, "sa_1", "mnd_live_secret"))
	clock := time.Now()
	m.now = func() time.Time { return clock }
	status := 200
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if id, key, _ := r.BasicAuth(); id != "sa_1" || key != "mnd_live_secret" || r.PostForm.Get("grant_type") != "client_credentials" {
			t.Errorf("signed in as %s with %v", id, r.PostForm)
		}
		if status != 200 {
			answer(w, status, M{"error": "invalid_scope"})
			return
		}
		answer(w, 200, M{"access_token": fmt.Sprintf("%s|%s|%d", r.PostForm.Get("scope"), r.PostForm.Get("resource"), i.calls.Load()), "token_type": "Bearer", "expires_in": 900})
	}
	want := For{Scopes: []string{"b", "a", "a"}}
	var all sync.WaitGroup
	for range 50 {
		all.Go(func() {
			if got, err := m.Token(t.Context(), want); got != "a b||1" || err != nil {
				t.Errorf("%s %v", got, err)
			}
		})
	}
	all.Wait()
	if got, _ := m.Token(t.Context(), For{Resource: "https://mcp.example.com/mcp"}); got != "|https://mcp.example.com/mcp|2" {
		t.Errorf("a tool's: %s", got)
	}
	clock = clock.Add(12 * time.Minute)
	if got, _ := m.Token(t.Context(), want); got != "a b||1" {
		t.Errorf("too early: %s", got)
	}
	// Near its end it is renewed, and used on while Mandra is away.
	clock, status = clock.Add(90*time.Second), 503
	for range 20 {
		if got, err := m.Token(t.Context(), want); got != "a b||1" || err != nil {
			t.Errorf("during an outage: %s %v", got, err)
		}
	}
	if n := i.calls.Load(); n != 3 {
		t.Errorf("%d calls", n)
	}
	clock = clock.Add(2 * time.Minute)
	if _, err := m.Token(t.Context(), want); !errors.Is(err, ErrUnavailable) {
		t.Errorf("after its end: %v", err)
	}
	status, clock = 400, clock.Add(2*time.Second)
	if _, err := m.Token(t.Context(), want); !IsCode(err, "invalid_scope") || errors.Is(err, ErrUnavailable) {
		t.Errorf("refused: %v", err)
	}
	status = 200
	if got, err := m.Token(t.Context(), want); got != "a b||6" || err != nil {
		t.Errorf("back again: %s %v", got, err)
	}
	if s := fmt.Sprintf("%v %+v %#v", m, m, m); strings.Contains(s, "secret") {
		t.Errorf("the key shows: %s", s)
	}
}

func TestMachineWithOwnKey(t *testing.T) {
	v := read(t).OwnKey
	key := must(ReadOwnKey(string(v.Private)))
	var got, want map[string]any
	_ = json.Unmarshal([]byte(key.Public()), &got)
	_ = json.Unmarshal(v.Public, &want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("public: %v, want %v", got, want)
	}
	if again := must(ReadOwnKey(key.Private())); again.Public() != key.Public() {
		t.Error("it changed on the way")
	}
	for _, shown := range []string{fmt.Sprint(key), fmt.Sprintf("%v %+v %#v", key, *key, key)} {
		if strings.Contains(shown, key.key.D.String()) || strings.Contains(shown, `"d"`) {
			t.Errorf("shown: %s", shown)
		}
	}
	made := must(NewOwnKey())
	if made.Public() == must(NewOwnKey()).Public() || strings.Contains(made.Public(), `"d"`) {
		t.Error("a new key")
	}
	for _, bad := range []string{"", "x", string(v.Public), `{"kty":"oct","k":"c2VjcmV0"}`, strings.Replace(string(v.Private), `"x"`, `"q"`, 1)} {
		if _, err := ReadOwnKey(bad); err == nil {
			t.Errorf("read %q", bad)
		}
	}

	i := newIssuer(t)
	seen := map[any]bool{}
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Header.Get("Authorization") != "" || r.PostForm.Get("client_id") != "sa_1" || r.PostForm.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			t.Errorf("signed in with %v", r.PostForm)
		}
		token := must(jwt.ParseSigned(r.PostForm.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256}))
		if h := token.Headers[0]; h.KeyID != want["kid"] || h.ExtraHeaders["typ"] != "client-authentication+jwt" {
			t.Errorf("header: %+v", h)
		}
		var public jose.JSONWebKey
		_ = json.Unmarshal(v.Public, &public)
		var c map[string]any
		if err := token.Claims(public.Key, &c); err != nil {
			t.Error(err)
		}
		life := c["exp"].(float64) - c["iat"].(float64)
		if c["iss"] != "sa_1" || c["sub"] != "sa_1" || c["aud"] != i.URL || seen[c["jti"]] || len(c["jti"].(string)) < 22 || life <= 0 || life > 300 {
			t.Errorf("claims: %v", c)
		}
		seen[c["jti"]] = true
		answer(w, 200, M{"access_token": "at", "token_type": "Bearer", "expires_in": 600})
	}
	m := must(NewMachineWithOwnKey(i.URL, "sa_1", key))
	for range 2 {
		if _, err := m.ActFor(t.Context(), "person"); err != nil {
			t.Fatal(err)
		}
	}
	if len(seen) != 2 {
		t.Errorf("%d statements for two calls", len(seen))
	}
	if _, err := NewMachineWithOwnKey(i.URL, "sa_1", nil); err == nil {
		t.Error("without a key")
	}
}

func TestAgent(t *testing.T) {
	second = time.Millisecond
	defer func() { second = time.Second }()
	i := newIssuer(t)
	n := 0
	m := must(NewMachineWithoutKey(i.URL, "sa_1", func(context.Context) (string, error) { n++; return fmt.Sprint("platform", n), nil }))
	var form url.Values
	reply := M{"access_token": "at", "token_type": "Bearer", "expires_in": 600, "scope": "orders.refund"}
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form = r.PostForm
		if r.Header.Get("Authorization") != "" || form.Get("client_id") != "sa_1" || form.Get("client_assertion") != fmt.Sprint("platform", n) || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
			t.Errorf("signed in with %v", form)
		}
		status := 200
		if reply["error"] != nil {
			status = 400
		}
		answer(w, status, reply)
	}
	if got, err := m.ActFor(t.Context(), "person", "orders.refund"); err != nil || got.AccessToken != "at" || form.Get("subject_token") != "person" || form.Get("scope") != "orders.refund" {
		t.Errorf("ActFor: %+v %v %v", got, err, form)
	}
	if got := m.AllowURL("a.b", "c.d"); got != i.URL+"/allow?agent=sa_1&scope=a.b+c.d" {
		t.Error(got)
	}
	reply = M{"error": "consent_required"}
	if _, err := m.ActFor(t.Context(), "person"); !IsCode(err, "consent_required") {
		t.Errorf("not allowed: %v", err)
	}
	reply = M{"auth_req_id": "req", "expires_in": 600, "interval": 5}
	asked, err := m.Ask(t.Context(), Approval{Person: "usr_1", Scopes: []string{"orders.refund"}, Message: "Refund order 17", Details: []map[string]any{{"type": "refund", "order": "17"}}, Life: time.Hour})
	if err != nil || form.Get("scope") != "openid orders.refund" || form.Get("login_hint") != "usr_1" || form.Get("requested_expiry") != "3600" || form.Get("authorization_details") != `[{"order":"17","type":"refund"}]` {
		t.Fatalf("Ask: %v %v", err, form)
	}
	reply = M{"error": "access_denied"}
	if _, err := m.Answer(t.Context(), asked); !IsCode(err, "access_denied") || form.Get("auth_req_id") != "req" {
		t.Errorf("Answer: %v", err)
	}
	if _, err := m.Introspect(t.Context(), "at"); err == nil {
		t.Error("introspection without a key")
	}
}

func TestIntrospect(t *testing.T) {
	i := newIssuer(t)
	m := must(NewMachine(i.URL, "sa_1", "k"))
	body := M{"active": true, "iss": i.URL, "sub": "usr_1", "scope": "a.b", "exp": 4102444800, "act": M{"sub": "sa_2"}}
	i.answer = func(w http.ResponseWriter, _ *http.Request) { answer(w, 200, body) }
	if c, err := m.Introspect(t.Context(), "at"); err != nil || c.Subject != "usr_1" || !c.Has("a.b") || !c.Agent() {
		t.Errorf("%+v %v", c, err)
	}
	for _, body = range []M{{"active": false}, {}, {"active": true, "iss": "https://evil.example", "sub": "usr_1"}} {
		if c, err := m.Introspect(t.Context(), "at"); c != nil || err != nil {
			t.Errorf("%+v %v", c, err)
		}
	}
}

func TestSecretsAreNotCarriedElsewhere(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	i := newIssuer(t)
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}
	for _, own := range []bool{false, true} {
		m, api := must(NewMachine(i.URL, "sa_1", "k")), must(NewAPI(i.URL, "org_1", "k"))
		if own {
			m.UseClient(http.DefaultClient)
			api.UseClient(http.DefaultClient)
		}
		if _, err := m.Token(t.Context(), For{}); err == nil {
			t.Error("a redirect gave a token")
		}
		if err := api.Do(t.Context(), "POST", "/members", M{}, nil); err == nil {
			t.Error("a redirect was followed")
		}
	}
	if reached {
		t.Error("a redirect was followed")
	}
}

func TestAPI(t *testing.T) {
	i := newIssuer(t)
	var path, auth, body, reply string
	status := http.StatusOK
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		sent, _ := io.ReadAll(r.Body)
		path, auth, body = r.Method+" "+r.URL.Path, r.Header.Get("Authorization"), string(sent)
		w.WriteHeader(status)
		fmt.Fprint(w, reply)
	}
	api := must(NewAPI(i.URL+"/", "org_1", "mnd_live_secret"))
	ctx := t.Context()

	reply = `{"allowed":true}`
	if ok, err := api.Can(ctx, "usr_1", In{Project: "prj_1"}, "orders.refund"); !ok || err != nil {
		t.Fatalf("Can: %v %v", ok, err)
	}
	if path != "POST /v1/orgs/org_1/permissions/check" || auth != "Bearer mnd_live_secret" ||
		body != `{"permissions":["orders.refund"],"project_id":"prj_1","user_id":"usr_1"}` {
		t.Fatalf("sent %s, %s, %s", path, auth, body)
	}
	_, _ = api.Can(ctx, "sa_1", In{App: "app_1"}, "a.b", "c.d")
	if body != `{"app_id":"app_1","permissions":["a.b","c.d"],"service_account_id":"sa_1"}` {
		t.Fatalf("sent %s", body)
	}
	for _, none := range []func() (bool, error){
		func() (bool, error) { return api.Can(ctx, "usr_1", In{}) },
		func() (bool, error) { return api.Can(ctx, "", In{}, "a.b") },
	} {
		if ok, err := none(); ok || err == nil {
			t.Error("an empty question was answered with yes")
		}
	}

	// An agent or a service account gets no further than its scopes, without a
	// question; a person's token says nothing about what they may do.
	body = ""
	for _, c := range []*Claims{nil, {Subject: "usr_1", Actor: &Actor{Subject: "sa_1"}, Scope: "orders.read"}, {Subject: "sa_1", Scope: "orders.read"}} {
		if ok, err := api.Allows(ctx, c, In{}, "orders.read", "orders.refund"); ok || err != nil || body != "" {
			t.Fatalf("more than the token says: %+v %v %v %s", c, ok, err, body)
		}
	}
	for _, c := range []*Claims{{Subject: "usr_1", Scope: "openid"}, {Subject: "usr_1", Actor: &Actor{Subject: "sa_1"}, Scope: "orders.read orders.refund"}} {
		body = ""
		if ok, err := api.Allows(ctx, c, In{}, "orders.refund"); !ok || err != nil || body != `{"permissions":["orders.refund"],"user_id":"usr_1"}` {
			t.Fatalf("within the token: %+v %v %v %s", c, ok, err, body)
		}
	}

	reply = `{"valid":true,"service_account_id":"sa_9","scopes":["orders.read"]}`
	if k, err := api.VerifyKey(ctx, "mnd_x"); err != nil || !k.Valid || k.ServiceAccountID != "sa_9" || body != `{"key":"mnd_x"}` {
		t.Fatalf("VerifyKey: %+v %v", k, err)
	}

	status, reply = http.StatusForbidden, `{"detail":"Your role does not allow this.","trace_id":"t1"}`
	_, err := api.Can(ctx, "usr_1", In{}, "a.b")
	var refused *APIError
	if !errors.As(err, &refused) || refused.Status != 403 || refused.Trace != "t1" || errors.Is(err, ErrUnavailable) || strings.Contains(fmt.Sprintf("%v %+v %#v", err, api, api), "secret") {
		t.Fatalf("a refusal: %v", err)
	}
	status = http.StatusBadGateway
	if ok, err := api.Can(ctx, "usr_1", In{}, "a.b"); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a bad gateway: %v %v", ok, err)
	}
	i.Close()
	if ok, err := api.Can(ctx, "usr_1", In{}, "a.b"); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no answer: %v %v", ok, err)
	}
	if _, err := NewAPI("https://id.example.com", "../org_2", "k"); err == nil {
		t.Error("an organization that is a path")
	}
}

func TestList(t *testing.T) {
	i := newIssuer(t)
	i.answer = func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("status") != "active" || q.Get("limit") != "100" {
			t.Errorf("asked %v", q)
		}
		rows := map[string][]M{"1": {{"id": "a"}, {"id": "b"}}, "2": {{"id": "c"}}}[q.Get("page")]
		if rows == nil {
			answer(w, 500, M{"detail": "too far"})
			return
		}
		answer(w, 200, M{"data": rows, "total": 3})
	}
	api := must(NewAPI(i.URL, "org_1", "k"))
	query := url.Values{"status": {"active"}}
	got := ""
	for row, err := range List[struct{ ID string }](t.Context(), api, "/members", query) {
		if err != nil {
			t.Fatal(err)
		}
		got += row.ID
	}
	if got != "abc" || len(query) != 1 {
		t.Errorf("%s %v", got, query)
	}
	for range List[M](t.Context(), api, "/members", query) {
		break
	}
	if n := i.calls.Load(); n != 3 {
		t.Errorf("%d calls: a loop that ends early must not ask for more", n)
	}
	i.answer = func(w http.ResponseWriter, _ *http.Request) { answer(w, 403, M{"detail": "no"}) }
	for _, err := range List[M](t.Context(), api, "/members", nil) {
		var refused *APIError
		if !errors.As(err, &refused) {
			t.Error(err)
		}
	}
}
