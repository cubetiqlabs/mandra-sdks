// A website that people sign in to with Mandra, and an API that takes its
// tokens. Sessions are kept in memory here: use your own store.
//
//	MANDRA_ISSUER=https://... MANDRA_APP=app_... MANDRA_SECRET=... go run ./examples/server
//
// In Mandra, give the app the redirect address http://localhost:3000/callback.
package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

const base = "http://localhost:3000"

type session struct {
	flow    *mandra.Flow   // while signing in
	person  *mandra.Person // after it
	idToken string
}

var sessions sync.Map // id to *session

func start(w http.ResponseWriter, s *session) {
	id := rand.Text()
	sessions.Store(id, s)
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: strings.HasPrefix(base, "https:")})
}

func current(r *http.Request) (string, *session) {
	c, err := r.Cookie("session")
	if err != nil {
		return "", &session{}
	}
	if s, ok := sessions.Load(c.Value); ok {
		return c.Value, s.(*session)
	}
	return "", &session{}
}

func main() {
	issuer, id := os.Getenv("MANDRA_ISSUER"), os.Getenv("MANDRA_APP")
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
		if _, s := current(r); s.person != nil {
			fmt.Fprintf(w, `Hello, %s. <form method="post" action="/logout"><button>Sign out</button></form>`, html.EscapeString(s.person.ID))
			return
		}
		fmt.Fprint(w, `<a href="/login">Sign in</a>`)
	})
	mux.HandleFunc("GET /login", func(w http.ResponseWriter, r *http.Request) {
		flow, err := app.SignIn(mandra.SignIn{RedirectURI: base + "/callback"})
		if err != nil {
			log.Print(err)
			http.Error(w, "Something went wrong.", http.StatusInternalServerError)
			return
		}
		start(w, &session{flow: flow})
		http.Redirect(w, r, flow.URL, http.StatusSeeOther)
	})
	mux.HandleFunc("GET /callback", func(w http.ResponseWriter, r *http.Request) {
		id, s := current(r)
		sessions.Delete(id) // a flow is good once, and a signed-in session gets a new id
		tokens, err := app.Finish(r.Context(), s.flow, r.URL.Query())
		if err != nil {
			log.Print(err)
			http.Error(w, "The sign-in did not work. Please try again.", http.StatusBadRequest)
			return
		}
		start(w, &session{person: tokens.Person, idToken: tokens.IDToken})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("POST /logout", func(w http.ResponseWriter, r *http.Request) {
		id, s := current(r)
		sessions.Delete(id)
		http.Redirect(w, r, app.SignOutURL(s.idToken, ""), http.StatusSeeOther)
	})
	// Mandra posts here when somebody signs out: the app's sign-out address.
	mux.Handle("POST /signed-out", auth.OnSignOut(func(_ context.Context, out mandra.SignOut) error {
		sessions.Range(func(id, s any) bool {
			if p := s.(*session).person; p != nil && p.Session == out.Session {
				sessions.Delete(id)
			}
			return true
		})
		return nil
	}))
	// An API: Authorization: Bearer <access token>.
	mux.Handle("GET /api/me", auth.Require("openid")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, mandra.From(r.Context()).Subject)
	})))

	log.Print("Open ", base)
	log.Fatal(http.ListenAndServe("localhost:3000", mux))
}
