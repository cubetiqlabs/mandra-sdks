package mandra

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	renewBefore = 2 * time.Minute
	retryAfter  = time.Second
	maxKept     = 1000 // tokens kept at once
)

// Machine gets tokens as a service account or an agent. Make one and share it.
type Machine struct {
	remote
	id    string
	login login
	keyed bool
	now   func() time.Time

	mu   sync.Mutex
	kept map[string]*kept
}

// kept is a token that is used until shortly before its end. turn is held by
// whoever gets the next one.
type kept struct {
	turn  chan struct{}
	token string
	ends  time.Time
	// While Mandra is away, those who queue get the last failure for a moment
	// and do not each wait for one of their own.
	failed time.Time
	err    error
}

// NewMachine takes a service account's id, sa_..., and its key, mnd_....
func NewMachine(issuer, id, key string) (*Machine, error) {
	if key == "" {
		return nil, errors.New("mandra: the key is missing")
	}
	m, err := newMachine(issuer, id, func(context.Context, url.Values) ([2]string, error) { return [2]string{id, key}, nil })
	if err == nil {
		m.keyed = true
	}
	return m, err
}

// NewMachineWithoutKey signs in with the token that GitHub Actions, Kubernetes
// or a cloud gives what runs there, so there is nothing to store. token is
// called each time one is needed; its only audience must be the issuer.
func NewMachineWithoutKey(issuer, id string, token func(ctx context.Context) (string, error)) (*Machine, error) {
	return newMachine(issuer, id, func(ctx context.Context, form url.Values) ([2]string, error) {
		assertion, err := token(ctx)
		if err == nil && assertion == "" {
			err = errors.New("mandra: the platform gave an empty token")
		}
		assert(form, id, assertion)
		return [2]string{}, err
	})
}

// assert signs in with a signed token in place of a secret (RFC 7523).
func assert(form url.Values, id, token string) {
	form.Set("client_id", id)
	form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
	form.Set("client_assertion", token)
}

func newMachine(issuer, id string, as login) (*Machine, error) {
	if id == "" {
		return nil, errors.New("mandra: the service account's id is missing")
	}
	r, err := newRemote(issuer)
	if err != nil {
		return nil, err
	}
	return &Machine{remote: r, id: id, login: as, now: time.Now, kept: map[string]*kept{}}, nil
}

// UseClient makes calls with a client of your own, for a proxy or a private
// certificate authority. Call it before anything else.
func (m *Machine) UseClient(c *http.Client) { m.client = direct(c) }

// String leaves the key out of logs.
func (m *Machine) String() string   { return "mandra.Machine(" + m.id + ")" }
func (m *Machine) GoString() string { return m.String() }

// For is what a token is wanted for.
type For struct {
	// Scopes are all that the roles and the key allow when left out.
	Scopes []string
	// Resource is a tool's address, for a token that works only there.
	Resource string
}

// Token is an access token to call a product's API with. It is kept and used
// again until shortly before it ends, so ask each time you need it.
func (m *Machine) Token(ctx context.Context, want For) (string, error) {
	scopes := slices.Sorted(slices.Values(want.Scopes))
	scope := strings.Join(slices.Compact(scopes), " ")
	k := m.slot(want.Resource + "\n" + scope)
	select {
	case k.turn <- struct{}{}:
		defer func() { <-k.turn }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	now := m.now()
	if k.ends.Sub(now) > renewBefore {
		return k.token, nil
	}
	err := k.err
	if now.Sub(k.failed) > retryAfter {
		var got tokenAnswer
		err = m.post(ctx, "/oauth2/token", url.Values{"grant_type": {"client_credentials"}, "scope": {scope}, "resource": {want.Resource}}, m.login, &got)
		if err == nil {
			err = got.check()
		}
		if err == nil {
			k.token, k.ends = got.AccessToken, now.Add(time.Duration(got.ExpiresIn)*time.Second)
			return k.token, nil
		}
		if errors.Is(err, ErrUnavailable) && ctx.Err() == nil {
			k.failed, k.err = m.now(), err
		}
	}
	if errors.Is(err, ErrUnavailable) && k.ends.Sub(now) > leeway {
		return k.token, nil // the one we have still works
	}
	return "", err
}

func (m *Machine) slot(name string) *kept {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := m.kept[name]
	if k == nil {
		if len(m.kept) >= maxKept {
			clear(m.kept)
		}
		k = &kept{turn: make(chan struct{}, 1)}
		m.kept[name] = k
	}
	return k
}

// Acting is a token to act for a person with. It is not renewed.
type Acting struct {
	AccessToken string
	Scopes      []string
	Expires     time.Time
}

func (m *Machine) acting(ctx context.Context, form url.Values) (*Acting, error) {
	asked := m.now()
	var got tokenAnswer
	if err := m.post(ctx, "/oauth2/token", form, m.login, &got); err != nil {
		return nil, err
	}
	if err := got.check(); err != nil {
		return nil, err
	}
	return &Acting{got.AccessToken, strings.Fields(got.Scope), asked.Add(time.Duration(got.ExpiresIn) * time.Second)}, nil
}

// ActFor gets a token for this agent to act for a person (RFC 8693).
// personToken is the access token that your app got when they signed in.
// IsCode(err, "consent_required") means that they have not allowed it: send
// them to AllowURL with the same scopes, and try again after.
func (m *Machine) ActFor(ctx context.Context, personToken string, scopes ...string) (*Acting, error) {
	return m.acting(ctx, url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"subject_token":      {personToken}, "scope": {strings.Join(scopes, " ")},
	})
}

// AllowURL is the page where a person lets this agent act for them.
func (m *Machine) AllowURL(scopes ...string) string {
	return m.issuer + "/allow?" + url.Values{"agent": {m.id}, "scope": {strings.Join(scopes, " ")}}.Encode()
}

// Approval is one action that a person is asked to approve.
type Approval struct {
	// Person is their id or email address.
	Person string
	Scopes []string
	// Message is what they read, such as "Refund order 17, 25.50 USD".
	Message string
	// Details is the action for your API to check: 1 to 5 objects, each with a
	// type and at most 10 texts, numbers or booleans.
	Details []map[string]any
	// Life is how long they have: 10 minutes when left out, at most a day.
	Life time.Duration
}

// Asked is an approval that somebody is thinking about.
type Asked struct {
	ID       string        `json:"id"`
	Expires  time.Time     `json:"expires"`
	Interval time.Duration `json:"interval"`
}

// Ask asks a person before this agent does something (OpenID CIBA). Then call
// Answer.
func (m *Machine) Ask(ctx context.Context, a Approval) (*Asked, error) {
	details, err := json.Marshal(a.Details)
	if err != nil {
		return nil, err
	}
	form := url.Values{
		"scope": {strings.Join(append([]string{"openid"}, a.Scopes...), " ")}, "login_hint": {a.Person},
		"binding_message": {a.Message}, "authorization_details": {string(details)},
	}
	if a.Life > 0 {
		form.Set("requested_expiry", seconds(a.Life))
	}
	var got struct {
		ID        string `json:"auth_req_id"`
		ExpiresIn int64  `json:"expires_in"`
		Interval  int64  `json:"interval"`
	}
	asked := time.Now()
	if err := m.post(ctx, "/oauth2/bc-authorize", form, m.login, &got); err != nil {
		return nil, err
	}
	if got.ID == "" || got.ExpiresIn <= 0 {
		return nil, refuse("the answer has no request id")
	}
	return &Asked{got.ID, asked.Add(time.Duration(got.ExpiresIn) * time.Second), interval(got.Interval)}, nil
}

// Answer waits for what the person says. IsCode(err, "access_denied") means no,
// and "expired_token" that they took too long. The token is for that one
// action.
func (m *Machine) Answer(ctx context.Context, a *Asked) (*Acting, error) {
	return wait(ctx, a.Expires, a.Interval, func() (*Acting, error) {
		return m.acting(ctx, url.Values{"grant_type": {"urn:openid:params:grant-type:ciba"}, "auth_req_id": {a.ID}})
	})
}

// Introspect asks Mandra whether an access token still counts, where a sign-out
// must be noticed at once. It is a call for each question. nil, nil is a token
// that does not count. It needs a key.
func (m *Machine) Introspect(ctx context.Context, token string) (*Claims, error) {
	if !m.keyed {
		return nil, errors.New("mandra: only a service account with a key can introspect")
	}
	return m.introspect(ctx, token, m.login)
}
