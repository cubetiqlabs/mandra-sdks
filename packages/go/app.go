package mandra

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// App signs people in to one app. Make one and share it.
type App struct {
	remote
	id, secret string
	verifier   *Verifier
}

// NewApp takes the app's id and, for a web app, its secret. A native app or a
// command line tool has none: leave it empty.
func NewApp(issuer, id, secret string) (*App, error) {
	if id == "" {
		return nil, errors.New("mandra: the app's id is missing")
	}
	v, err := NewVerifier(issuer, id)
	if err != nil {
		return nil, err
	}
	return &App{remote: v.remote, id: id, secret: secret, verifier: v}, nil
}

// UseClient makes calls with a client of your own, for a proxy or a private
// certificate authority. Call it before anything else.
func (a *App) UseClient(c *http.Client) {
	a.client = direct(c)
	a.verifier.client = a.client
}

// String leaves the secret out of logs.
func (a *App) String() string   { return "mandra.App(" + a.id + ")" }
func (a *App) GoString() string { return a.String() }

func (a *App) login(_ context.Context, form url.Values) ([2]string, error) {
	if a.secret == "" {
		form.Set("client_id", a.id)
	}
	return [2]string{a.id, a.secret}, nil
}

// SignIn is what to ask for. Only RedirectURI is needed.
type SignIn struct {
	// RedirectURI is one of the app's, letter by letter.
	RedirectURI string
	// Scopes are openid, profile and email when left out. Add offline_access
	// for a refresh token.
	Scopes []string
	// Prompt is none for a silent check, login for a fresh sign-in.
	Prompt string
	// MaxAge refuses a sign-in that is older.
	MaxAge time.Duration
	// LoginHint is the email address to fill in.
	LoginHint string
	// Resource is a tool's address, for a token that works only there. No ID
	// token comes with it.
	Resource string
}

// Flow is a sign-in that has begun. Send the browser to URL, and keep the rest
// where only that browser's next request finds it: in its session on your
// server, or in an encrypted cookie that is HttpOnly, Secure and SameSite=Lax.
// It is good once: remove it before Finish.
type Flow struct {
	URL         string        `json:"-"`
	State       string        `json:"state"`
	Nonce       string        `json:"nonce"`
	Verifier    string        `json:"verifier"`
	RedirectURI string        `json:"redirect_uri"`
	Resource    string        `json:"resource,omitempty"`
	MaxAge      time.Duration `json:"max_age,omitempty"`
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func scopesOr(scopes []string, resource string) string {
	if len(scopes) == 0 && resource == "" {
		scopes = []string{"openid", "profile", "email"}
	}
	return strings.Join(scopes, " ")
}

// SignIn begins a sign-in.
func (a *App) SignIn(in SignIn) (*Flow, error) {
	if in.RedirectURI == "" {
		return nil, errors.New("mandra: the redirect address is missing")
	}
	f := &Flow{State: random(), Nonce: random(), Verifier: random(), RedirectURI: in.RedirectURI, Resource: in.Resource, MaxAge: in.MaxAge}
	q := url.Values{
		"response_type": {"code"}, "client_id": {a.id}, "redirect_uri": {in.RedirectURI},
		"state": {f.State}, "nonce": {f.Nonce}, "code_challenge": {challengeOf(f.Verifier)}, "code_challenge_method": {"S256"},
	}
	for name, value := range map[string]string{
		"scope": scopesOr(in.Scopes, in.Resource), "prompt": in.Prompt, "login_hint": in.LoginHint, "resource": in.Resource,
	} {
		if value != "" {
			q.Set(name, value)
		}
	}
	if in.MaxAge > 0 {
		q.Set("max_age", seconds(in.MaxAge))
	}
	f.URL = a.issuer + "/oauth2/authorize?" + q.Encode()
	return f, nil
}

// Tokens is what a sign-in gives.
type Tokens struct {
	// AccessToken is for your own API, for ten minutes.
	AccessToken string
	// RefreshToken gets the next one. Store it as a secret, and replace it each
	// time. Empty without offline_access.
	RefreshToken string
	// IDToken is for SignOutURL. Who signed in is in Person.
	IDToken string
	// Scopes is what the person allowed, which may be less than you asked.
	Scopes  []string
	Expires time.Time
	// Person is nil when no ID token came: with a Resource, or without openid.
	Person *Person
}

// Person is who signed in. Their name and address are in UserInfo.
type Person struct {
	// ID is usr_..., and never changes. Use it, not the address, as your key.
	ID string
	// Session is what a sign-out will name: keep it with your own session.
	Session  string
	SignedIn time.Time
	// Methods is how they proved who they are: mfa, sso and others (amr).
	Methods []string
}

// Finish ends a sign-in, when the browser is back at the redirect address.
// query is that request's. An error is an *OAuthError when Mandra or the person
// said no, and wraps ErrInvalid when the answer is not for this flow.
func (a *App) Finish(ctx context.Context, f *Flow, query url.Values) (*Tokens, error) {
	if f == nil || f.State == "" || f.Verifier == "" || f.Nonce == "" {
		return nil, refuse("no sign-in has begun in this browser")
	}
	for _, name := range []string{"state", "iss", "code", "error"} {
		if len(query[name]) > 1 {
			return nil, refuse(name + " came twice")
		}
	}
	if subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(f.State)) != 1 {
		return nil, refuse("the state is of another sign-in")
	}
	// RFC 9207: an answer of another server is not mixed up with ours.
	if iss := query.Get("iss"); iss != a.issuer && (iss != "" || !query.Has("error")) {
		return nil, refuse("the answer is of another issuer")
	}
	if code := query.Get("error"); code != "" {
		return nil, &OAuthError{Status: http.StatusBadRequest, Code: code, Description: query.Get("error_description")}
	}
	if query.Get("code") == "" {
		return nil, refuse("no code")
	}
	t, err := a.tokens(ctx, url.Values{
		"grant_type": {"authorization_code"}, "code": {query.Get("code")}, "redirect_uri": {f.RedirectURI},
		"code_verifier": {f.Verifier}, "resource": {f.Resource},
	}, &f.Nonce)
	if err != nil {
		return nil, err
	}
	if t.Person == nil && f.Resource == "" {
		return nil, refuse("no ID token came")
	}
	if f.MaxAge > 0 && t.Person != nil && a.verifier.now().Sub(t.Person.SignedIn) > f.MaxAge+leeway {
		return nil, refuse("the sign-in is too old")
	}
	return t, nil
}

// Refresh gets the next tokens. Keep the new RefreshToken: the old one ends.
// IsCode(err, "invalid_grant") means that the person has to sign in again. Give
// the resource again if the sign-in had one.
func (a *App) Refresh(ctx context.Context, refreshToken string, resource ...string) (*Tokens, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}, "resource": {strings.Join(resource, "")}}
	t, err := a.tokens(ctx, form, nil)
	if err == nil && t.RefreshToken == "" {
		t.RefreshToken = refreshToken
	}
	return t, err
}

type tokenAnswer struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
}

func (t *tokenAnswer) check() error {
	if t.AccessToken == "" || t.ExpiresIn <= 0 || !strings.EqualFold(t.TokenType, "Bearer") {
		return refuse("the answer has no access token")
	}
	return nil
}

func (a *App) tokens(ctx context.Context, form url.Values, nonce *string) (*Tokens, error) {
	asked := a.verifier.now()
	var got tokenAnswer
	if err := a.post(ctx, "/oauth2/token", form, a.login, &got); err != nil {
		return nil, err
	}
	if err := got.check(); err != nil {
		return nil, err
	}
	t := &Tokens{
		AccessToken: got.AccessToken, RefreshToken: got.RefreshToken, IDToken: got.IDToken,
		Scopes: strings.Fields(got.Scope), Expires: asked.Add(time.Duration(got.ExpiresIn) * time.Second),
	}
	if got.IDToken != "" {
		var err error
		if t.Person, err = a.person(ctx, got.IDToken, nonce); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// person checks an ID token. nonce is nil when the request could not have one.
func (a *App) person(ctx context.Context, token string, nonce *string) (*Person, error) {
	var c struct {
		Subject  string          `json:"sub"`
		Session  string          `json:"sid"`
		Party    string          `json:"azp"`
		Nonce    string          `json:"nonce"`
		Methods  []string        `json:"amr"`
		SignedIn int64           `json:"auth_time"`
		Use      string          `json:"token_use"`
		Events   json.RawMessage `json:"events"`
	}
	typ, err := a.verifier.open(ctx, token, &c)
	if err != nil {
		return nil, err
	}
	switch {
	case c.Subject == "" || c.Use != "" || typ == accessType || c.Events != nil:
		return nil, refuse("not an ID token")
	case c.Party != "" && c.Party != a.id:
		return nil, refuse("an ID token of another app")
	case nonce != nil && subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(*nonce)) != 1:
		return nil, refuse("the nonce is of another sign-in")
	}
	return &Person{ID: c.Subject, Session: c.Session, SignedIn: time.Unix(c.SignedIn, 0), Methods: c.Methods}, nil
}

// UserInfo is what a person let the app know. Empty is what they did not.
type UserInfo struct {
	ID            string   `json:"sub"`
	Name          string   `json:"name"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Groups        []string `json:"groups"`
}

// UserInfo asks who an access token is for. It refuses at once after a
// sign-out. person is Tokens.Person.ID, so that nobody else's answer is taken
// for theirs.
func (a *App) UserInfo(ctx context.Context, accessToken, person string) (*UserInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.issuer+"/userinfo", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	status, body, err := a.send(req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		refused := &OAuthError{Code: "invalid_token"}
		_ = json.Unmarshal(body, refused)
		refused.Status = status
		return nil, refused
	}
	var u UserInfo
	if json.Unmarshal(body, &u) != nil || u.ID == "" || u.ID != person {
		return nil, refuse("the answer is about somebody else")
	}
	return &u, nil
}

// Revoke ends this sign-in to the app. Either of its tokens will do.
func (a *App) Revoke(ctx context.Context, token string) error {
	return a.post(ctx, "/oauth2/revoke", url.Values{"token": {token}}, a.login, nil)
}

// SignOutURL is where to send the browser to sign out of Mandra too. next is
// one of the app's sign-out redirect addresses, or empty.
func (a *App) SignOutURL(idToken, next string) string {
	q := url.Values{"client_id": {a.id}}
	if idToken != "" {
		q.Set("id_token_hint", idToken)
	}
	if next != "" {
		q.Set("post_logout_redirect_uri", next)
	}
	return a.issuer + "/oauth2/logout?" + q.Encode()
}

// Introspect asks Mandra whether an access token still counts, where a sign-out
// must be noticed at once. It is a call for each question. nil, nil is a token
// that does not count. The app needs a secret.
func (a *App) Introspect(ctx context.Context, token string) (*Claims, error) {
	if a.secret == "" {
		return nil, errors.New("mandra: only an app with a secret can introspect")
	}
	return a.introspect(ctx, token, a.login)
}

func (m *remote) introspect(ctx context.Context, token string, as login) (*Claims, error) {
	var out struct {
		Active bool `json:"active"`
		Claims
	}
	if err := m.post(ctx, "/oauth2/introspect", url.Values{"token": {token}}, as, &out); err != nil {
		return nil, err
	}
	if !out.Active || out.Issuer != m.issuer || out.Subject == "" {
		return nil, nil
	}
	return &out.Claims, nil
}

// DeviceSignIn is a sign-in on a device without a browser. Show the person
// VerificationURI and UserCode; VerificationURIComplete is for a QR code.
type DeviceSignIn struct {
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	// Code is this device's secret.
	Code     string        `json:"-"`
	Expires  time.Time     `json:"-"`
	Interval time.Duration `json:"-"`
	resource string
}

// StartDevice begins one, for a command line tool or a television (RFC 8628).
// Then call WaitDevice. Only Scopes and Resource of in count.
func (a *App) StartDevice(ctx context.Context, in SignIn) (*DeviceSignIn, error) {
	var got struct {
		DeviceSignIn
		Code      string `json:"device_code"`
		ExpiresIn int64  `json:"expires_in"`
		Interval  int64  `json:"interval"`
	}
	asked := time.Now()
	form := url.Values{"scope": {scopesOr(in.Scopes, in.Resource)}, "resource": {in.Resource}}
	if err := a.post(ctx, "/oauth2/device_authorization", form, a.login, &got); err != nil {
		return nil, err
	}
	if got.Code == "" || got.UserCode == "" || got.VerificationURI == "" || got.ExpiresIn <= 0 {
		return nil, refuse("the answer has no device code")
	}
	d := got.DeviceSignIn
	d.Code, d.resource = got.Code, in.Resource
	d.Expires, d.Interval = asked.Add(time.Duration(got.ExpiresIn)*time.Second), interval(got.Interval)
	return &d, nil
}

// WaitDevice waits for the person's answer. IsCode(err, "access_denied") means
// no, and "expired_token" that they took too long.
func (a *App) WaitDevice(ctx context.Context, d *DeviceSignIn) (*Tokens, error) {
	return wait(ctx, d.Expires, d.Interval, func() (*Tokens, error) {
		return a.tokens(ctx, url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {d.Code}, "resource": {d.resource},
		}, nil)
	})
}

func seconds(d time.Duration) string { return strconv.Itoa(int(d.Seconds())) }

func interval(seconds int64) time.Duration {
	if seconds <= 0 {
		seconds = 5 // as RFC 8628 and CIBA say
	}
	return time.Duration(seconds) * time.Second
}

// second is shorter in tests.
var second = time.Second

// wait asks again and again until there is an answer. Without one from Mandra
// it goes on, more slowly.
func wait[T any](ctx context.Context, until time.Time, every time.Duration, ask func() (*T, error)) (*T, error) {
	every = every / time.Second * second
	for {
		if time.Now().After(until) {
			return nil, &OAuthError{Status: http.StatusBadRequest, Code: "expired_token", Description: "Nobody answered in time."}
		}
		timer := time.NewTimer(every)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		got, err := ask()
		switch {
		case err == nil:
			return got, nil
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case IsCode(err, "authorization_pending"):
		case IsCode(err, "slow_down"):
			every += 5 * second
		case errors.Is(err, ErrUnavailable):
			every = min(every*2, 60*second)
		default:
			return nil, err
		}
	}
}
