// A website that people sign in to. It stays signed in, calls the orders API
// for the person, and signs them out everywhere. Sessions are in memory: use
// your own store.
package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

const site = "http://localhost:3000"

type session struct {
	person *mandra.Person
	name   string

	mu     sync.Mutex // a refresh token works once, so one refresh at a time
	tokens *mandra.Tokens
}

var (
	flows    sync.Map // sign-ins that have begun: key to *mandra.Flow
	sessions sync.Map // key to *session
)

// accessToken is one for this person, renewed a minute before it ends.
func (s *session) accessToken(ctx context.Context, app *mandra.App) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens.RefreshToken != "" && time.Until(s.tokens.Expires) < time.Minute {
		next, err := app.Refresh(ctx, s.tokens.RefreshToken)
		if err != nil {
			return "", err
		}
		next.IDToken = cmp.Or(next.IDToken, s.tokens.IDToken) // a refresh may bring none
		s.tokens = next
	}
	return s.tokens.AccessToken, nil
}

func setCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode}) // and Secure, on https
}

func readCookie(r *http.Request, name string) string {
	if c, err := r.Cookie(name); err == nil {
		return c.Value
	}
	return ""
}

func current(r *http.Request) *session {
	if s, ok := sessions.Load(readCookie(r, "session")); ok {
		return s.(*session)
	}
	return nil
}

// failed keeps the text of an error in the log; the browser gets a short answer.
func failed(w http.ResponseWriter, err error) {
	log.Print(err)
	status := http.StatusBadRequest
	if errors.Is(err, mandra.ErrUnavailable) {
		status = http.StatusServiceUnavailable
	}
	http.Error(w, "That did not work. Please try again.", status)
}

func main() {
	issuer := cmp.Or(os.Getenv("MANDRA_ISSUER"), "https://mandra-staging.cubis.tech")
	id := os.Getenv("MANDRA_APP")
	app, err := mandra.NewApp(issuer, id, os.Getenv("MANDRA_SECRET"))
	if err != nil {
		log.Fatal(err)
	}
	auth, err := mandra.NewVerifier(issuer, id)
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		s := current(r)
		if s == nil {
			fmt.Fprint(w, `<a href="/login">Sign in</a>`)
			return
		}
		fmt.Fprintf(w, `Hello, %s. <a href="/orders">Orders</a>
			<form method="post" action="/logout"><button>Sign out</button></form>`, html.EscapeString(s.name))
	})

	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		flow, err := app.SignIn(mandra.SignIn{
			RedirectURI: site + "/callback",
			Scopes:      []string{"openid", "profile", "email", "offline_access"},
		})
		if err != nil {
			failed(w, err)
			return
		}
		key := rand.Text()
		flows.Store(key, flow)
		setCookie(w, "flow", key)
		http.Redirect(w, r, flow.URL, http.StatusSeeOther)
	})

	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		kept, _ := flows.LoadAndDelete(readCookie(r, "flow")) // it is good once
		flow, _ := kept.(*mandra.Flow)
		tokens, err := app.Finish(r.Context(), flow, r.URL.Query())
		if err != nil {
			failed(w, err)
			return
		}
		info, err := app.UserInfo(r.Context(), tokens.AccessToken, tokens.Person.ID)
		if err != nil {
			failed(w, err)
			return
		}
		key := rand.Text() // always a new one
		sessions.Store(key, &session{person: tokens.Person, tokens: tokens,
			name: cmp.Or(info.Name, info.Email, tokens.Person.ID)})
		setCookie(w, "session", key)
		setCookie(w, "flow", "")
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	// Needs the "api" example.
	mux.HandleFunc("GET /orders", func(w http.ResponseWriter, r *http.Request) {
		s := current(r)
		if s == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		token, err := s.accessToken(r.Context(), app)
		if mandra.IsCode(err, "invalid_grant") { // the sign-in has ended
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if err != nil {
			failed(w, err)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), "GET", "http://localhost:3001/orders", nil)
		if err != nil {
			failed(w, err)
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		answer, err := http.DefaultClient.Do(req)
		if err != nil {
			failed(w, err)
			return
		}
		defer answer.Body.Close()
		w.WriteHeader(answer.StatusCode)
		_, _ = io.Copy(w, answer.Body)
	})

	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		idToken := ""
		if s := current(r); s != nil {
			s.mu.Lock()
			idToken = s.tokens.IDToken
			s.mu.Unlock()
		}
		sessions.Delete(readCookie(r, "session"))
		setCookie(w, "session", "")
		http.Redirect(w, r, app.SignOutURL(idToken, site), http.StatusSeeOther)
	})

	// Mandra posts here when somebody signs out somewhere else.
	mux.Handle("POST /signed-out", auth.OnSignOut(func(_ context.Context, out mandra.SignOut) error {
		sessions.Range(func(key, s any) bool {
			if s.(*session).person.Session == out.Session {
				sessions.Delete(key)
			}
			return true
		})
		return nil
	}))

	log.Print("Open ", site)
	log.Fatal(http.ListenAndServe("localhost:3000", mux))
}
