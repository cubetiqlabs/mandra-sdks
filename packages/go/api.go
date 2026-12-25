package mandra

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// API calls Mandra for one organization. Make one and share it.
type API struct {
	remote
	org, key string
}

// NewAPI uses a service account's key, mnd_....
func NewAPI(issuer, org, key string) (*API, error) {
	if org == "" || key == "" {
		return nil, errors.New("mandra: the organization's id or the key is missing")
	}
	if strings.ContainsAny(org, "/?#\\") || checkPath("/"+org) != nil {
		return nil, errors.New("mandra: that is not an organization's id")
	}
	m, err := newRemote(issuer)
	if err != nil {
		return nil, err
	}
	return &API{m, org, key}, nil
}

// UseClient makes calls with a client of your own, for a proxy or a private
// certificate authority. Call it before anything else.
func (a *API) UseClient(c *http.Client) { a.client = direct(c) }

// String leaves the key out of logs.
func (a *API) String() string   { return "mandra.API(" + a.org + ")" }
func (a *API) GoString() string { return a.String() }

// APIError is a call that Mandra refused.
type APIError struct {
	Status int    `json:"-"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	// Trace is Mandra's own id for the call, to quote to whoever runs it.
	Trace string `json:"trace_id"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("mandra answered %d: %s (%s)", e.Status, e.Detail, e.Trace)
}

// Unwrap makes a refusal that will pass by itself an ErrUnavailable.
func (e *APIError) Unwrap() error {
	if e.Status >= 500 || e.Status == http.StatusTooManyRequests {
		return ErrUnavailable
	}
	return nil
}

// In is where a permission is needed. Leave it empty for the whole organization.
type In struct{ Project, App string }

// Allows says whether a caller may do all of these, right now. It is what to
// ask about a token: an agent or a service account may do only what its scopes
// say too, whatever the person or account behind it may do.
func (a *API) Allows(ctx context.Context, caller *Claims, in In, permissions ...string) (bool, error) {
	if caller == nil {
		return false, nil
	}
	if (caller.Agent() || strings.HasPrefix(caller.Subject, "sa_")) && !caller.Has(permissions...) {
		return false, nil
	}
	return a.Can(ctx, caller.Subject, in, permissions...)
}

// Can says whether a person or a service account may do all of these, right
// now. For whoever sent a token use Allows.
func (a *API) Can(ctx context.Context, who string, in In, permissions ...string) (bool, error) {
	if who == "" || len(permissions) == 0 {
		return false, errors.New("mandra: say who, and which permissions")
	}
	ask := map[string]any{"permissions": permissions}
	if strings.HasPrefix(who, "sa_") {
		ask["service_account_id"] = who
	} else {
		ask["user_id"] = who
	}
	if in.Project != "" {
		ask["project_id"] = in.Project
	}
	if in.App != "" {
		ask["app_id"] = in.App
	}
	var out struct {
		Allowed bool `json:"allowed"`
	}
	err := a.Do(ctx, http.MethodPost, "/permissions/check", ask, &out)
	return err == nil && out.Allowed, err
}

// Key is what Mandra knows about an API key.
type Key struct {
	Valid            bool       `json:"valid"`
	ID               string     `json:"key_id"`
	ServiceAccountID string     `json:"service_account_id"`
	Kind             string     `json:"kind"` // service or agent
	ProjectID        string     `json:"project_id"`
	Scopes           []string   `json:"scopes"`
	ExpiresAt        *time.Time `json:"expires_at"`
}

// VerifyKey looks up an API key that a customer sent you. Check Valid.
func (a *API) VerifyKey(ctx context.Context, key string) (*Key, error) {
	var out Key
	if err := a.Do(ctx, http.MethodPost, "/keys/verify", map[string]string{"key": key}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// List goes through every page of a list, such as "/members". query may filter
// it, and may be nil. T is what one row is read into.
//
//	for member, err := range mandra.List[Member](ctx, api, "/members", nil) {
func List[T any](ctx context.Context, a *API, path string, query url.Values) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		var none T
		if strings.Contains(path, "?") {
			yield(none, errors.New("mandra: give the query by itself"))
			return
		}
		q := url.Values{}
		for name, values := range query {
			q[name] = values
		}
		q.Set("limit", "100")
		seen := 0
		for page := 1; ; page++ {
			q.Set("page", strconv.Itoa(page))
			var got struct {
				Data  []T `json:"data"`
				Total int `json:"total"`
			}
			if err := a.Do(ctx, http.MethodGet, path+"?"+q.Encode(), nil, &got); err != nil {
				yield(none, err)
				return
			}
			for _, row := range got.Data {
				if !yield(row, nil) {
					return
				}
			}
			if seen += len(got.Data); len(got.Data) == 0 || seen >= got.Total {
				return
			}
		}
	}
}

// checkPath refuses a path that could leave the organization, as an id from
// somebody else could make it.
func checkPath(path string) error {
	route, _, _ := strings.Cut(path, "?")
	bad := route != "" && route[0] != '/' || strings.HasPrefix(route, "//") || strings.Contains(route, `\`) ||
		strings.ContainsFunc(path, func(r rune) bool { return r <= ' ' || r == '#' || r == 0x7f })
	for part := range strings.SplitSeq(route, "/") {
		plain, err := url.PathUnescape(part)
		bad = bad || err != nil || plain == "." || plain == ".."
	}
	if bad {
		return errors.New("mandra: that is not a path of the API")
	}
	return nil
}

// Do makes any other call. path is what comes after /v1/orgs/:org; put ids
// through url.PathEscape. in and out may be nil. An error is an *APIError, or
// wraps ErrUnavailable when Mandra did not answer.
func (a *API) Do(ctx context.Context, method, path string, in, out any) error {
	if err := checkPath(path); err != nil {
		return err
	}
	var body io.Reader
	if in != nil {
		sent, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(sent)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.issuer+"/v1/orgs/"+url.PathEscape(a.org)+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.key)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	status, answer, err := a.send(req)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		refused := &APIError{}
		_ = json.Unmarshal(answer, refused)
		refused.Status = status
		return refused
	}
	if out == nil || len(answer) == 0 {
		return nil
	}
	return json.Unmarshal(answer, out)
}
