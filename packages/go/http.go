package mandra

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Version is sent to Mandra with every call.
const Version = "0.1.0-rc.0"

const (
	callTime  = 10 * time.Second
	maxAnswer = 8 << 20
)

var (
	// ErrInvalid covers every reason a token, a sign-in or a webhook is refused.
	// Its text says which, for the log; do not show it to the caller.
	ErrInvalid = errors.New("refused")
	// ErrUnavailable means Mandra did not answer, so nothing can be said about
	// the caller. Answer 503, not 401.
	ErrUnavailable = errors.New("Mandra is unavailable")
)

// OAuthError is Mandra's refusal of a sign-in or a token.
type OAuthError struct {
	Status int `json:"-"`
	// Code is a word to act on, such as invalid_grant or consent_required.
	Code string `json:"error"`
	// Description is for the log.
	Description string `json:"error_description"`
}

func (e *OAuthError) Error() string {
	return strings.TrimSuffix("mandra refused: "+e.Code+": "+e.Description, ": ")
}

// Unwrap makes a refusal that will pass by itself an ErrUnavailable.
func (e *OAuthError) Unwrap() error {
	if e.Status >= 500 || e.Status == http.StatusTooManyRequests || e.Code == "temporarily_unavailable" {
		return ErrUnavailable
	}
	return nil
}

// IsCode reports whether err is an OAuthError with this code.
func IsCode(err error, code string) bool {
	var refused *OAuthError
	return errors.As(err, &refused) && refused.Code == code
}

func refuse(why string) error { return fmt.Errorf("%w: %s", ErrInvalid, why) }

// checkIssuer returns Mandra's address without a slash at the end. Secrets and
// keys go there, so it is https, or this computer.
func checkIssuer(issuer string) (string, error) {
	u, err := url.Parse(issuer)
	switch {
	case err != nil || u.Host == "" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(issuer, "?#"):
		return "", errors.New("mandra: the issuer is not a complete address")
	case u.Scheme == "https":
	case u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback()):
	default:
		return "", errors.New("mandra: the issuer must use https")
	}
	return strings.TrimRight(issuer, "/"), nil
}

// One pool for the whole program. Go keeps only two idle connections to a host
// otherwise, and a busy server would make a new one for most calls.
var transport = func() http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 64
	return t
}()

// remote is a Mandra to call.
type remote struct {
	issuer string
	client *http.Client
}

func newRemote(issuer string) (remote, error) {
	issuer, err := checkIssuer(issuer)
	return remote{issuer, direct(&http.Client{Transport: transport, Timeout: callTime})}, err
}

// direct is c without redirects: Mandra sends none, and one would carry a
// secret to somewhere else.
func direct(c *http.Client) *http.Client {
	own := *c
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &own
}

func (m *remote) send(req *http.Request) (status int, body []byte, err error) {
	req.Header.Set("User-Agent", "mandra-go/"+Version)
	req.Header.Set("Accept", "application/json")
	res, err := m.client.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer res.Body.Close()
	body, err = io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err == nil && len(body) > maxAnswer {
		err = errors.New("the answer is too large")
	}
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return res.StatusCode, body, nil
}

// login is how an app or a service account proves itself.
type login func(ctx context.Context, req url.Values) (basic [2]string, err error)

// post sends a form to one of the OAuth endpoints.
func (m *remote) post(ctx context.Context, path string, form url.Values, as login, out any) error {
	basic, err := as(ctx, form)
	if err != nil {
		return err
	}
	for name, values := range form {
		if values[0] == "" {
			form.Del(name)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic[1] != "" {
		// RFC 6749, section 2.3.1: both are form-encoded first.
		req.SetBasicAuth(url.QueryEscape(basic[0]), url.QueryEscape(basic[1]))
	}
	status, body, err := m.send(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		refused := &OAuthError{}
		_ = json.Unmarshal(body, refused)
		refused.Status = status
		if refused.Code == "" {
			refused.Code = fmt.Sprintf("http_%d", status)
		}
		return refused
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("%w: the answer is not JSON", ErrUnavailable)
	}
	return nil
}
