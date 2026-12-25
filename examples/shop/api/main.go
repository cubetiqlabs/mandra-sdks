// The shop's API. It takes tokens of people, from the website, and of agents
// that act for them, and always knows which of the two it is talking to.
package main

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"time"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

func must[T any](v T, err error) T {
	if err != nil {
		log.Fatal(err)
	}
	return v
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func refuse(w http.ResponseWriter, status int, why string) {
	reply(w, status, map[string]string{"error": why})
}

func main() {
	issuer, project := os.Getenv("MANDRA_ISSUER"), os.Getenv("MANDRA_PROJECT")
	// A person's token is for the app they signed in to, an agent's for the
	// project.
	auth := must(mandra.NewVerifier(issuer, os.Getenv("MANDRA_APP"), project))
	ask := must(mandra.NewAPI(issuer, os.Getenv("MANDRA_ORG"), os.Getenv("MANDRA_KEY")))
	shop := newShop()

	// may lets a request through when its token is good, and Mandra says that
	// the caller has the permission right now. For an agent, that is what the
	// person may do and also what they let the agent do.
	may := func(permission string, next func(http.ResponseWriter, *http.Request, *mandra.Claims)) http.Handler {
		return auth.Require()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			caller := mandra.From(r.Context())
			ok, err := ask.Allows(r.Context(), caller, mandra.In{Project: project}, permission)
			if err != nil {
				log.Print(err)
				refuse(w, http.StatusServiceUnavailable, "try again in a moment")
				return
			}
			if !ok {
				refuse(w, http.StatusForbidden, "you may not do that: it takes "+permission)
				return
			}
			next(w, r, caller)
		}))
	}

	mux := http.NewServeMux()
	mux.Handle("GET /orders", may("orders.read", func(w http.ResponseWriter, _ *http.Request, _ *mandra.Claims) {
		reply(w, http.StatusOK, shop.List())
	}))
	mux.Handle("POST /orders/{id}/refund", may("orders.refund", func(w http.ResponseWriter, r *http.Request, caller *mandra.Claims) {
		order, err := shop.Refund(r.PathValue("id"), caller)
		// Both names go in the log: who it was for, and who did it.
		log.Printf("refund order=%q person=%s client=%s agent=%t approval=%q error=%v", r.PathValue("id"), caller.Subject, caller.ClientID, caller.Agent(), caller.Approval, err)
		switch {
		case errors.Is(err, errUnknown):
			refuse(w, http.StatusNotFound, err.Error())
		case errors.Is(err, errNoYes):
			refuse(w, http.StatusForbidden, err.Error())
		case err != nil:
			refuse(w, http.StatusConflict, err.Error())
		default:
			reply(w, http.StatusOK, order)
		}
	}))

	server := &http.Server{Addr: "localhost:" + os.Getenv("PORT"), Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Print("The API is at http://", server.Addr)
	log.Fatal(server.ListenAndServe())
}
