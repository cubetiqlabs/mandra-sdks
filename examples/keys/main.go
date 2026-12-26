// An API that customers call with an API key which they got from Mandra.
package main

import (
	"cmp"
	"fmt"
	"log"
	"net/http"
	"os"
	"slices"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

const permission = "orders.read"

func main() {
	issuer := cmp.Or(os.Getenv("MANDRA_ISSUER"), "https://mandra-staging.cubis.tech")
	project := os.Getenv("MANDRA_PROJECT")
	api, err := mandra.NewAPI(issuer, os.Getenv("MANDRA_ORG"), os.Getenv("MANDRA_KEY")) // this server's own
	if err != nil {
		log.Fatal(err)
	}
	unavailable := func(w http.ResponseWriter, err error) {
		log.Print(err)
		http.Error(w, "Try again in a moment.", http.StatusServiceUnavailable)
	}

	http.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		key, err := api.VerifyKey(r.Context(), r.Header.Get("X-API-Key"))
		if err != nil { // Mandra did not answer, so nothing is known about the key
			unavailable(w, err)
			return
		}
		if !key.Valid {
			http.Error(w, "Unknown key.", http.StatusUnauthorized)
			return
		}
		if key.ProjectID != project {
			http.Error(w, "This key is for another project.", http.StatusForbidden)
			return
		}
		// Both count: what the key is for, and what its owner may do right now.
		holds := slices.Contains(key.Scopes, "*") || slices.Contains(key.Scopes, permission)
		may, err := api.Can(r.Context(), key.ServiceAccountID, mandra.In{Project: project}, permission)
		if err != nil {
			unavailable(w, err)
			return
		}
		if !holds || !may {
			http.Error(w, "That takes "+permission+".", http.StatusForbidden)
			return
		}
		fmt.Fprintf(w, "Hello, %s.\n", key.ServiceAccountID)
	})

	log.Print("http://localhost:3002")
	log.Fatal(http.ListenAndServe("localhost:3002", nil))
}
