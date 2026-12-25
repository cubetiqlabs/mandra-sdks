package main

import (
	"errors"
	"testing"

	mandra "github.com/cubetiqlabs/mandra-sdks/packages/go"
)

func agent(approval string, details ...map[string]any) *mandra.Claims {
	return &mandra.Claims{Subject: "usr_1", Actor: &mandra.Actor{Subject: "sa_1"}, Approval: approval, Details: details}
}

func yes(order string, amount float64) map[string]any {
	return map[string]any{"type": "refund", "order": order, "amount": amount}
}

func TestAnAgentNeedsAYesToThisVeryRefund(t *testing.T) {
	for name, caller := range map[string]*mandra.Claims{
		"nobody said yes":     agent(""),
		"no details":          agent("apr_1"),
		"another order":       agent("apr_1", yes("18", 25.50)),
		"another amount":      agent("apr_1", yes("17", 9)),
		"another action":      agent("apr_1", map[string]any{"type": "cancel", "order": "17", "amount": 25.50}),
		"more than one":       agent("apr_1", yes("17", 25.50), yes("18", 9)),
		"an agent for itself": {Subject: "sa_1", Profile: "ai_agent"},
	} {
		if _, err := newShop().Refund("17", caller); !errors.Is(err, errNoYes) {
			t.Errorf("%s: %v", name, err)
		}
	}
	shop := newShop()
	got, err := shop.Refund("17", agent("apr_1", yes("17", 25.50)))
	if err != nil || got.Refund.Person != "usr_1" || got.Refund.Agent != "sa_1" {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := shop.Refund("17", agent("apr_2", yes("17", 25.50))); !errors.Is(err, errDone) {
		t.Errorf("twice: %v", err)
	}
	shop.used["apr_3"] = true
	if _, err := shop.Refund("18", agent("apr_3", yes("18", 9))); !errors.Is(err, errUsedOnce) {
		t.Errorf("an old yes: %v", err)
	}
}

func TestAPersonRefundsByThemselves(t *testing.T) {
	if got, err := newShop().Refund("18", &mandra.Claims{Subject: "usr_1"}); err != nil || got.Refund.Agent != "" {
		t.Errorf("%+v %v", got, err)
	}
	if _, err := newShop().Refund("1", &mandra.Claims{Subject: "usr_1"}); !errors.Is(err, errUnknown) {
		t.Errorf("no such order: %v", err)
	}
}
