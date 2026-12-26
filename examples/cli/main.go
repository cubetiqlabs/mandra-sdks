// A command line tool that people sign in to with a browser, on this computer
// or on their phone.
package main

import (
	"cmp"
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	issuer := cmp.Or(os.Getenv("MANDRA_ISSUER"), "https://mandra-staging.cubis.tech")
	app, err := mandra.NewApp(issuer, os.Getenv("MANDRA_CLI"), "") // a native app has no secret
	if err != nil {
		log.Fatal(err)
	}

	device, err := app.StartDevice(ctx, mandra.SignIn{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Open %s and enter %s\n", device.VerificationURI, device.UserCode)
	tokens, err := app.WaitDevice(ctx, device)
	switch {
	case mandra.IsCode(err, "access_denied"):
		log.Fatal("You said no.")
	case mandra.IsCode(err, "expired_token"):
		log.Fatal("The code has expired.")
	case err != nil:
		log.Fatal(err)
	}
	info, err := app.UserInfo(ctx, tokens.AccessToken, tokens.Person.ID)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Signed in as %s (%s)\n", cmp.Or(info.Name, info.Email), tokens.Person.ID)
}
