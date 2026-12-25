package main

import (
	"errors"
	"sync"
	"time"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

// Order is something that was sold. Refund is nil until somebody gives the
// money back.
type Order struct {
	ID       string  `json:"id"`
	Item     string  `json:"item"`
	Customer string  `json:"customer"`
	Amount   float64 `json:"amount"`
	Refund   *Refund `json:"refund,omitempty"`
}

// Refund says who did it: the person, and the agent when one did it for them.
type Refund struct {
	Person   string    `json:"person"`
	Agent    string    `json:"agent,omitempty"`
	Approval string    `json:"approval,omitempty"`
	At       time.Time `json:"at"`
}

var (
	errUnknown  = errors.New("there is no such order")
	errDone     = errors.New("this order was refunded before")
	errNoYes    = errors.New("an agent needs a person's yes to this very refund")
	errUsedOnce = errors.New("that yes was used before")
)

// Shop keeps the orders in memory. A real one has a database, where the order
// and the approval are written in one transaction.
type Shop struct {
	mu     sync.Mutex
	orders []Order
	used   map[string]bool // approvals
}

func newShop() *Shop {
	return &Shop{used: map[string]bool{}, orders: []Order{
		{ID: "17", Item: "Mondulkiri beans, 1 kg", Customer: "Sokha", Amount: 25.50},
		{ID: "18", Item: "Iced latte, six cans", Customer: "Dara", Amount: 9.00},
		{ID: "19", Item: "Ceramic dripper", Customer: "Bopha", Amount: 14.25},
	}}
}

// List is a copy, so that nobody reads what is being changed.
func (s *Shop) List() []Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Order(nil), s.orders...)
}

// Refund gives the money back, once. A person may do it by themselves. An agent
// needs the person's yes to this order and this amount, and each yes counts
// once.
func (s *Shop) Refund(id string, caller *mandra.Claims) (Order, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.orders {
		o := &s.orders[i]
		if o.ID != id {
			continue
		}
		if o.Refund != nil {
			return *o, errDone
		}
		r := &Refund{Person: caller.Subject, At: time.Now().UTC()}
		if caller.Agent() {
			if !approves(caller, *o) {
				return *o, errNoYes
			}
			if s.used[caller.Approval] {
				return *o, errUsedOnce
			}
			s.used[caller.Approval] = true
			r.Agent, r.Approval = caller.Actor.Subject, caller.Approval
		}
		o.Refund = r
		return *o, nil
	}
	return Order{}, errUnknown
}

// approves is whether a person said yes to refunding this order for its whole
// amount. What they saw is in the token, signed by Mandra.
func approves(caller *mandra.Claims, o Order) bool {
	if caller.Approval == "" || caller.Actor == nil || len(caller.Details) != 1 {
		return false
	}
	d := caller.Details[0]
	return d["type"] == "refund" && d["order"] == o.ID && d["amount"] == o.Amount
}
