// An MCP server for AI assistants. They sign their person in with Mandra, and
// get a token that works here and nowhere else.
package main

import (
	"cmp"
	"context"
	"log"
	"net/http"
	"net/url"
	"os"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type findOrder struct {
	ID string `json:"id" jsonschema:"the order's number"`
}

// serverFor has the tools, for one caller.
func serverFor(r *http.Request) *mcp.Server {
	caller := mandra.From(r.Context())
	server := mcp.NewServer(&mcp.Implementation{Name: "orders", Version: "1.0.0"}, nil)
	mcp.AddTool(server, &mcp.Tool{
		Name:        "find_order",
		Description: "Finds an order by its number",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in findOrder) (*mcp.CallToolResult, any, error) {
		log.Printf("find_order %q for %s by %s", in.ID, caller.Subject, caller.ClientID)
		text := "Not found."
		if in.ID == "17" {
			text = "Mondulkiri beans, 25.50 USD"
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, nil, nil
	})
	return server
}

func main() {
	issuer := cmp.Or(os.Getenv("MANDRA_ISSUER"), "https://mandra-staging.cubis.tech")
	address := os.Getenv("MCP_URL") // its public address, as the console has it
	auth, err := mandra.NewTool(issuer, address, "orders.read")
	if err != nil {
		log.Fatal(err)
	}
	at, err := url.Parse(address)
	if err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	// Where an assistant learns who signs people in. Anybody may read it. The 401
	// names this address, so the assistant knows what to do.
	mux.Handle(auth.Metadata())
	// No sessions: each request has its token.
	tools := mcp.NewStreamableHTTPHandler(serverFor, &mcp.StreamableHTTPOptions{
		Stateless: true,
		// A tunnel sends its own name to localhost. The token keeps other sites out.
		DisableLocalhostProtection: true,
	})
	mux.Handle(at.Path, auth.Require("orders.read")(tools))

	log.Print("MCP server for ", address)
	log.Fatal(http.ListenAndServe("localhost:3004", mux))
}
