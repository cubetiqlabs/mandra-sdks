// A service that signs in as itself, with a key pair of its own, and calls the
// orders API.
package main

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

func main() {
	ctx := context.Background()
	// The private key is never sent; Mandra has the public half.
	key, err := mandra.ReadOwnKey(os.Getenv("MANDRA_SERVICE_KEY"))
	if err != nil {
		log.Fatal(err)
	}
	issuer := cmp.Or(os.Getenv("MANDRA_ISSUER"), "https://mandra-staging.cubis.tech")
	service, err := mandra.NewMachineWithOwnKey(issuer, os.Getenv("MANDRA_SERVICE"), key)
	if err != nil {
		log.Fatal(err)
	}

	// Ask for the token each time: it is kept, and renewed when needed.
	token, err := service.Token(ctx, mandra.For{Scopes: []string{"orders.read"}})
	if err != nil {
		log.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost:3001/orders", nil)
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	answer, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(answer.StatusCode, string(body))
}
