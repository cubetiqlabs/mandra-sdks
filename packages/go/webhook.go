package mandra

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const webhookAge = 5 * time.Minute

// Event is something that happened in your organization.
type Event struct {
	// ID is the same each time an event is sent again: handle each one once.
	ID string `json:"-"`
	// Type is the action, as the audit log names it: member.joined.
	Type      string         `json:"type"`
	Timestamp time.Time      `json:"timestamp"`
	Data      map[string]any `json:"data"`
}

// ReadWebhook reads a message sent to one of your webhooks. secret is the
// whsec_... shown when it was made. An error wraps ErrInvalid when the message
// is not from Mandra or is older than five minutes: answer 400.
func ReadWebhook(secret string, r *http.Request) (*Event, error) {
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	return readWebhook(secret, r.Header, body, time.Now())
}

func readWebhook(secret string, h http.Header, body []byte, now time.Time) (*Event, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return nil, refuse("the webhook secret is not one of Mandra's")
	}
	id, at := h.Get("webhook-id"), h.Get("webhook-timestamp")
	seconds, err := strconv.ParseInt(at, 10, 64)
	if id == "" || err != nil {
		return nil, refuse("not a webhook message")
	}
	if age := now.Sub(time.Unix(seconds, 0)); age > webhookAge || age < -webhookAge {
		return nil, refuse("the message is too old")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + at + "."))
	mac.Write(body)
	want := []byte("v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	// Two signatures come while a secret is being replaced.
	for _, got := range strings.Fields(h.Get("webhook-signature")) {
		if hmac.Equal([]byte(got), want) {
			e := &Event{ID: id}
			return e, json.Unmarshal(body, e)
		}
	}
	return nil, refuse("the message is not signed with this secret")
}
