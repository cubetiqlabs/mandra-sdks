// Hears what happens in your organization, such as somebody who joined.
package main

import (
	"log"
	"net/http"
	"os"
	"sync"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

func main() {
	secret := os.Getenv("MANDRA_WEBHOOK_SECRET")
	var seen sync.Map // in a database, for at least a day

	http.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) {
		// It checks the bytes as they came: read no body before this.
		event, err := mandra.ReadWebhook(secret, r)
		if err != nil {
			log.Print(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if _, again := seen.LoadOrStore(event.ID, true); !again { // it can come twice
			log.Print(event.Type, " ", event.Data)
		}
		w.WriteHeader(http.StatusNoContent) // within 5 seconds: leave slow work for later
	})

	log.Print("http://localhost:3003")
	log.Fatal(http.ListenAndServe("localhost:3003", nil))
}
