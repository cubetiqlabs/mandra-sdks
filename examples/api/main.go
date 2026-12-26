// An orders API. It takes tokens of people, services and agents, asks Mandra
// what the caller may do right now, and refunds for an agent only with a
// person's yes to that very refund.
package main

import (
	"cmp"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"sync"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

type order struct {
	ID       string  `json:"id"`
	Item     string  `json:"item"`
	Amount   float64 `json:"amount"`
	Refunded bool    `json:"refunded"`
}

var (
	mu     sync.Mutex
	orders = []*order{
		{ID: "17", Item: "Mondulkiri beans, 1 kg", Amount: 25.5},
		{ID: "18", Item: "Iced latte, six cans", Amount: 9},
	}
	used = map[string]bool{} // approvals; in a database, next to the refund
)

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func refuse(w http.ResponseWriter, status int, why string) {
	reply(w, status, map[string]string{"error": why})
}

func list(w http.ResponseWriter, _ *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	reply(w, http.StatusOK, orders)
}

// approved is whether a person said yes to this refund. Mandra signed what they
// saw.
func approved(caller *mandra.Claims, o *order) bool {
	if caller.Approval == "" || used[caller.Approval] || len(caller.Details) != 1 {
		return false
	}
	seen := caller.Details[0]
	return seen["type"] == "refund" && seen["order"] == o.ID && seen["amount"] == o.Amount
}

func refund(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	defer mu.Unlock()
	caller := mandra.From(r.Context())
	for _, o := range orders {
		if o.ID != r.PathValue("id") {
			continue
		}
		if o.Refunded {
			refuse(w, http.StatusConflict, "it was refunded before")
			return
		}
		by := "them"
		if caller.Agent() {
			if !approved(caller, o) {
				refuse(w, http.StatusForbidden, "an agent needs a person's yes to this refund")
				return
			}
			used[caller.Approval] = true
			by = caller.Actor.Subject
		}
		o.Refunded = true
		// Log both: who it was for, and who did it.
		log.Printf("refund %s for %s by %s", o.ID, caller.Subject, by)
		reply(w, http.StatusOK, o)
		return
	}
	refuse(w, http.StatusNotFound, "there is no such order")
}

func main() {
	issuer := cmp.Or(os.Getenv("MANDRA_ISSUER"), "https://mandra-staging.cubis.tech")
	project := os.Getenv("MANDRA_PROJECT")
	// People's tokens are for the app they signed in to; those of services and
	// agents are for the project.
	auth, err := mandra.NewVerifier(issuer, os.Getenv("MANDRA_APP"), os.Getenv("MANDRA_CLI"), project)
	if err != nil {
		log.Fatal(err)
	}
	api, err := mandra.NewAPI(issuer, os.Getenv("MANDRA_ORG"), os.Getenv("MANDRA_KEY"))
	if err != nil {
		log.Fatal(err)
	}

	// may lets a request through with a good token, when Mandra says that the
	// caller has the permission right now.
	may := func(permission string, next http.HandlerFunc) http.Handler {
		return auth.Require()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ok, err := api.Allows(r.Context(), mandra.From(r.Context()), mandra.In{Project: project}, permission)
			switch {
			case err != nil: // nothing is known, so nobody gets in
				log.Print(err)
				refuse(w, http.StatusServiceUnavailable, "try again in a moment")
			case !ok:
				refuse(w, http.StatusForbidden, "that takes "+permission)
			default:
				next(w, r)
			}
		}))
	}
	mux := http.NewServeMux()
	mux.Handle("GET /orders", may("orders.read", list))
	mux.Handle("POST /orders/{id}/refund", may("orders.refund", refund))

	log.Print("http://localhost:3001/orders")
	log.Fatal(http.ListenAndServe("localhost:3001", mux))
}
