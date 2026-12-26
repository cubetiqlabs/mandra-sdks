// An AI agent that reads a person's orders for them, and refunds one only after
// they said yes to it.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"time"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

type order struct {
	ID     string  `json:"id"`
	Item   string  `json:"item"`
	Amount float64 `json:"amount"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	issuer := cmp.Or(os.Getenv("MANDRA_ISSUER"), "https://mandra-staging.cubis.tech")
	key, err := mandra.ReadOwnKey(os.Getenv("MANDRA_AGENT_KEY"))
	if err != nil {
		return err
	}
	agent, err := mandra.NewMachineWithOwnKey(issuer, os.Getenv("MANDRA_AGENT"), key)
	if err != nil {
		return err
	}

	// 1. The person signs in. In a product, your app does it and hands over the
	// token.
	app, err := mandra.NewApp(issuer, os.Getenv("MANDRA_CLI"), "")
	if err != nil {
		return err
	}
	device, err := app.StartDevice(ctx, mandra.SignIn{})
	if err != nil {
		return err
	}
	fmt.Printf("Open %s and enter %s\n", device.VerificationURI, device.UserCode)
	signedIn, err := app.WaitDevice(ctx, device)
	if err != nil {
		return err
	}

	// 2. The agent reads as them, with no more than they allowed.
	acting, err := actFor(ctx, agent, signedIn.AccessToken)
	if err != nil {
		return err
	}
	var orders []order
	if err := call(ctx, acting.AccessToken, "GET", "/orders", &orders); err != nil {
		return err
	}
	o := orders[0] // a real agent would let its model choose
	fmt.Printf("Found order %s: %s\n", o.ID, o.Item)

	// 3. It asks before it does something. The token that comes back is for this
	// refund only, and the API checks that.
	asked, err := agent.Ask(ctx, mandra.Approval{
		Person:  signedIn.Person.ID,
		Scopes:  []string{"orders.refund"},
		Message: fmt.Sprintf("Refund order %s, %.2f USD", o.ID, o.Amount),
		Details: []map[string]any{{"type": "refund", "order": o.ID, "amount": o.Amount}},
	})
	if err != nil {
		return err
	}
	fmt.Printf("Say yes or no at %s/account\n", issuer)
	yes, err := agent.Answer(ctx, asked)
	switch {
	case mandra.IsCode(err, "access_denied"):
		fmt.Println("You said no. Nothing was done.")
		return nil
	case mandra.IsCode(err, "expired_token"):
		fmt.Println("Nobody answered in time.")
		return nil
	case err != nil:
		return err
	}
	if err := call(ctx, yes.AccessToken, "POST", "/orders/"+o.ID+"/refund", nil); err != nil {
		return err
	}
	fmt.Println("Refunded.")
	return nil
}

// actFor asks for the right to act for a person until they have allowed it.
func actFor(ctx context.Context, agent *mandra.Machine, personToken string) (*mandra.Acting, error) {
	for shown := false; ; shown = true {
		acting, err := agent.ActFor(ctx, personToken, "orders.read")
		if !mandra.IsCode(err, "consent_required") {
			return acting, err
		}
		if !shown {
			fmt.Println("Allow it at", agent.AllowURL("orders.read"))
		}
		select {
		case <-time.After(3 * time.Second):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

func call(ctx context.Context, token, method, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost:3001"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	answer, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer answer.Body.Close()
	body, err := io.ReadAll(answer.Body)
	if err != nil {
		return err
	}
	if answer.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", answer.Status, body)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(body, out)
}
