// Package webhook tells the service a personal token names that the token's
// tools may have changed, so an agent that cached the list can read
// it again. The request names the token by the hash valetkey stores, never by
// the token, and is signed with a secret only the user has seen.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/vault"
)

// SecretPrefix starts every signing secret.
const SecretPrefix = "whsec_"

// Notifier sends the events. A nil *Notifier sends nothing.
type Notifier struct {
	Store *store.Store
	Vault *vault.Vault
	Guard *netguard.Guard // without allowed hosts: a webhook is https to a public address
	Log   *slog.Logger

	Wait    time.Duration   // events for one token within it become one; 0 means 2s
	Retry   []time.Duration // waits before each further attempt; nil means 5s, 30s
	Timeout time.Duration   // for one attempt; 0 means 10s

	mu    sync.Mutex
	state map[string]int // by user and token hash: waiting, sending or sendAgain
}

func aad(userID string, hash []byte) []byte {
	return []byte("webhook/" + userID + "/" + hex.EncodeToString(hash))
}

// Set gives the user's token with this hash a webhook URL and a new secret,
// and returns the secret, which cannot be read back afterwards.
func (n *Notifier) Set(ctx context.Context, userID string, hash []byte, to string) (string, error) {
	if _, err := n.Guard.CheckURL(to); err != nil {
		return "", err
	}
	secret := SecretPrefix + rand.Text() + rand.Text()
	err := n.Store.SetTokenWebhook(ctx, userID, hash, to, n.Vault.Seal([]byte(secret), aad(userID, hash)))
	return secret, err
}

// Clear removes the token's webhook.
func (n *Notifier) Clear(ctx context.Context, userID string, hash []byte) error {
	return n.Store.SetTokenWebhook(ctx, userID, hash, "", nil)
}

// What a token's event is doing; no entry means nothing.
const (
	waiting   = iota + 1 // the coalescing timer is running
	sending              // a delivery, retries included, is under way
	sendAgain            // and another event arrived meanwhile
)

// Token says the tools of the token with this hash may have changed.
// It returns at once; the request is sent later, from another goroutine.
// However many events arrive, one token has at most one delivery under way
// and one more to follow it.
func (n *Notifier) Token(userID string, hash []byte) {
	if n == nil {
		return
	}
	key := userID + "/" + string(hash)
	n.mu.Lock()
	defer n.mu.Unlock()
	switch n.state[key] {
	case 0:
		if n.state == nil {
			n.state = map[string]int{}
		}
		n.schedule(key, userID, hash)
	case sending:
		n.state[key] = sendAgain
	}
}

// schedule starts the coalescing timer. The caller holds n.mu.
func (n *Notifier) schedule(key, userID string, hash []byte) {
	n.state[key] = waiting
	// ponytail: pending events live in memory and die with the process; the
	// receiver keeps a manual reload. Add a table if a missed event ever matters.
	time.AfterFunc(or(n.Wait, 2*time.Second), func() {
		n.mu.Lock()
		n.state[key] = sending
		n.mu.Unlock()
		n.deliver(userID, hash)
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.state[key] == sendAgain {
			n.schedule(key, userID, hash)
		} else {
			delete(n.state, key)
		}
	})
}

// User says the tools of every live token of the user may have changed.
// Tokens without a webhook are skipped.
func (n *Notifier) User(userID string) {
	if n == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		hashes, err := n.Store.WebhookTokens(ctx, userID)
		if err != nil {
			n.Log.Warn("webhook: list tokens", "user", userID, "err", err)
			return
		}
		for _, h := range hashes {
			n.Token(userID, h)
		}
	}()
}

// Test sends one event for the token now, with no retry, and returns the
// receiver's status code, or store.ErrNotFound when the token has no webhook.
func (n *Notifier) Test(ctx context.Context, userID string, hash []byte) (int, error) {
	url, secret, err := n.load(ctx, userID, hash)
	if err != nil {
		return 0, err
	}
	_, body := event(hash)
	return n.post(ctx, url, secret, body)
}

func (n *Notifier) deliver(userID string, hash []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	url, secret, err := n.load(ctx, userID, hash)
	cancel()
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	if err != nil {
		n.Log.Warn("webhook: load", "user", userID, "err", err)
		return
	}
	waits := n.Retry
	if waits == nil {
		waits = []time.Duration{5 * time.Second, 30 * time.Second}
	}
	// One event however often it is tried, so the receiver can tell a retry.
	id, body := event(hash)
	for attempt := 0; ; attempt++ {
		code, err := n.post(context.Background(), url, secret, body)
		if err == nil && code/100 == 2 {
			n.Log.Info("webhook delivered", "user", userID, "event", id, "status", code)
			return
		}
		again := code == http.StatusTooManyRequests || code >= 500 || (err != nil && !errors.Is(err, netguard.ErrNotPublic))
		if !again || attempt >= len(waits) {
			n.Log.Warn("webhook dropped", "user", userID, "event", id, "status", code, "attempts", attempt+1, "err", err)
			return
		}
		time.Sleep(waits[attempt])
	}
}

// load returns the token's webhook URL and signing secret, or
// store.ErrNotFound when it has none or has expired.
func (n *Notifier) load(ctx context.Context, userID string, hash []byte) (string, []byte, error) {
	url, sealed, err := n.Store.TokenWebhook(ctx, userID, hash)
	if err != nil {
		return "", nil, err
	}
	secret, err := n.Vault.Open(sealed, aad(userID, hash))
	return url, secret, err
}

// event builds the body for one event and returns it with the event's ID.
func event(hash []byte) (id string, body []byte) {
	var b [16]byte
	rand.Read(b[:])                             // never fails since Go 1.24
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80 // UUID version 4
	id = fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
	body, _ = json.Marshal(map[string]string{
		"token_sha256": hex.EncodeToString(hash),
		"event_id":     id,
		"at":           time.Now().UTC().Format(time.RFC3339),
	})
	return id, body
}

// post makes one attempt and returns the receiver's status code. Its error
// never holds the URL, whose path or query may be a secret of the receiver's.
func (n *Notifier) post(ctx context.Context, to string, secret, body []byte) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, or(n.Timeout, 10*time.Second))
	defer cancel()
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, to, bytes.NewReader(body))
	if err != nil {
		return 0, errors.New("the webhook URL is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Valetkey-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	c := n.Guard.Client()
	// A redirect could lead anywhere, so its 3xx is the answer.
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	return resp.StatusCode, nil
}

func or(d, fallback time.Duration) time.Duration {
	if d == 0 {
		return fallback
	}
	return d
}
