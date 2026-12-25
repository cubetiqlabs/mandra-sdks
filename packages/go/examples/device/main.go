// A command line tool that people sign in to with their browser.
//
//	MANDRA_ISSUER=https://... MANDRA_APP=app_... go run ./examples/device
//
// In Mandra, turn on device sign-in for the app. A native app has no secret.
package main

import (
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
	app, err := mandra.NewApp(os.Getenv("MANDRA_ISSUER"), os.Getenv("MANDRA_APP"), "")
	if err != nil {
		log.Fatal(err)
	}
	device, err := app.StartDevice(ctx, mandra.SignIn{})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Open %s and enter %s\n", device.VerificationURI, device.UserCode)
	tokens, err := app.WaitDevice(ctx, device)
	if mandra.IsCode(err, "access_denied") {
		log.Fatal("You said no.")
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Signed in as", tokens.Person.ID)
}
