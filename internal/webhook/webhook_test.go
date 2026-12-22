package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/store"
	"github.com/rahmadafandi/valetkey/internal/vault"
)

var ctx = context.Background()

type got struct {
	sig, ua, ctype string
	body           []byte
}

// receiver records each request and answers with the next status in answers (the last one repeats).
type receiver struct {
	*httptest.Server
	mu      sync.Mutex
	reqs    []got
	answers []int
	arrived chan struct{}
}

func newReceiver(t *testing.T, answers ...int) *receiver {
	r := &receiver{answers: answers, arrived: make(chan struct{}, 16)}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.reqs = append(r.reqs, got{req.Header.Get("X-Valetkey-Signature"), req.Header.Get("User-Agent"), req.Header.Get("Content-Type"), b})
		code := r.answers[min(len(r.reqs), len(r.answers))-1]
		r.mu.Unlock()
		if code/100 == 3 {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(code)
		io.WriteString(w, "a body nobody may see")
		r.arrived <- struct{}{}
	}))
	t.Cleanup(r.Close)
	return r
}

func (r *receiver) wait(t *testing.T, n int) []got {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-r.arrived:
		case <-time.After(3 * time.Second):
			t.Fatalf("request %d of %d never arrived", i+1, n)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]got(nil), r.reqs...)
}

func (r *receiver) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.reqs)
}

func setup(t *testing.T) (*Notifier, store.User) {
	s := store.OpenTest(t)
	u, err := s.UpsertUser(ctx, "rahmad@example.com")
	if err != nil {
		t.Fatal(err)
	}
	v, _ := vault.New(make([]byte, 32))
	n := &Notifier{Store: s, Vault: v, Guard: &netguard.Guard{AllowHosts: []string{"127.0.0.1"}},
		Log: slog.New(slog.DiscardHandler), Wait: 20 * time.Millisecond, Retry: []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}}
	return n, u
}

func TestEventIsSignedAndCarriesOnlyTheDigest(t *testing.T) {
	n, u := setup(t)
	r := newReceiver(t, 202)
	secret, err := n.Set(ctx, u.ID, r.URL+"/hook")
	if err != nil || !strings.HasPrefix(secret, "whsec_") || len(secret) < 40 {
		t.Fatalf("Set: %q %v", secret, err)
	}
	hash := sha256.Sum256([]byte("vk_token"))
	n.Token(u.ID, hash[:])
	g := r.wait(t, 1)[0]

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(g.body)
	if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); g.sig != want {
		t.Errorf("signature = %q, want %q", g.sig, want)
	}
	if g.ctype != "application/json" || !strings.HasPrefix(g.ua, "valetkey/") {
		t.Errorf("headers: %q %q", g.ctype, g.ua)
	}
	var body map[string]string
	if err := json.Unmarshal(g.body, &body); err != nil {
		t.Fatal(err)
	}
	if len(body) != 3 || body["token_sha256"] != hex.EncodeToString(hash[:]) || body["event_id"] == "" {
		t.Errorf("body = %s", g.body)
	}
	at, err := time.Parse(time.RFC3339, body["at"])
	if err != nil || time.Since(at) > time.Minute || at.Location() != time.UTC {
		t.Errorf("at = %q %v", body["at"], err)
	}
	if strings.Contains(string(g.body), "vk_token") {
		t.Error("the token itself was sent")
	}
}

func TestEventsForOneTokenAreCoalesced(t *testing.T) {
	n, u := setup(t)
	r := newReceiver(t, 202)
	n.Set(ctx, u.ID, r.URL)
	n.Token(u.ID, []byte("a"))
	n.Token(u.ID, []byte("a"))
	n.Token(u.ID, []byte("b"))
	r.wait(t, 2)
	time.Sleep(100 * time.Millisecond)
	if c := r.count(); c != 2 {
		t.Errorf("%d requests, want one per token", c)
	}
	n.Token(u.ID, []byte("a")) // the window is over, so this is a new event
	r.wait(t, 1)
}

func TestUserSendsOneEventPerLiveToken(t *testing.T) {
	n, u := setup(t)
	r := newReceiver(t, 202)
	n.Set(ctx, u.ID, r.URL)
	past := time.Now().Add(-time.Minute)
	for name, exp := range map[string]*time.Time{"live": nil, "dead": &past} {
		if _, err := n.Store.CreatePersonalToken(ctx, store.PersonalToken{UserID: u.ID, Name: name, Tools: []string{}, Scope: []byte(`{}`), ExpiresAt: exp}, []byte(name)); err != nil {
			t.Fatal(err)
		}
	}
	n.User(u.ID)
	g := r.wait(t, 1)
	time.Sleep(100 * time.Millisecond)
	if r.count() != 1 || !strings.Contains(string(g[0].body), hex.EncodeToString([]byte("live"))) {
		t.Errorf("%d requests, first %s", r.count(), g[0].body)
	}
}

func TestRetries(t *testing.T) {
	for name, c := range map[string]struct {
		answers []int
		want    int
	}{
		"a 503 is retried until it succeeds": {[]int{503, 202}, 2},
		"a 429 is retried":                   {[]int{429, 202}, 2},
		"retries run out":                    {[]int{500}, 3},
		"a 400 is dropped at once":           {[]int{400}, 1},
		"a redirect is not followed":         {[]int{302}, 1},
	} {
		t.Run(name, func(t *testing.T) {
			n, u := setup(t)
			r := newReceiver(t, c.answers...)
			n.Set(ctx, u.ID, r.URL)
			n.Token(u.ID, []byte("a"))
			r.wait(t, c.want)
			time.Sleep(100 * time.Millisecond)
			if got := r.count(); got != c.want {
				t.Errorf("%d requests, want %d", got, c.want)
			}
		})
	}
}

func TestNothingIsSentWithoutAWebhook(t *testing.T) {
	n, u := setup(t)
	r := newReceiver(t, 202)
	n.Token(u.ID, []byte("a"))
	n.User(u.ID)
	n.Set(ctx, u.ID, r.URL)
	if err := n.Remove(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	n.Token(u.ID, []byte("b"))
	time.Sleep(150 * time.Millisecond)
	if r.count() != 0 {
		t.Errorf("%d requests", r.count())
	}
	var none *Notifier
	none.Token(u.ID, []byte("a")) // a nil notifier does nothing
	none.User(u.ID)
}

func TestTestReportsTheStatusOnly(t *testing.T) {
	n, u := setup(t)
	r := newReceiver(t, 401)
	if _, err := n.Test(ctx, u.ID, nil); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("no webhook: %v", err)
	}
	n.Set(ctx, u.ID, r.URL)
	code, err := n.Test(ctx, u.ID, nil)
	if err != nil || code != 401 {
		t.Fatalf("Test = %d %v", code, err)
	}
	if g := r.wait(t, 1)[0]; !strings.Contains(string(g.body), strings.Repeat("0", 64)) {
		t.Errorf("a test without a token sends zeros: %s", g.body)
	}
	time.Sleep(50 * time.Millisecond)
	if r.count() != 1 {
		t.Errorf("a test is one attempt, got %d", r.count())
	}
}

func TestSetRefusesABadURLAndDeliveryRefusesAPrivateAddress(t *testing.T) {
	n, u := setup(t)
	n.Guard = &netguard.Guard{}
	for _, bad := range []string{"http://example.com/hook", "https://user:pw@example.com/", "not a url", ""} {
		if _, err := n.Set(ctx, u.ID, bad); err == nil {
			t.Errorf("Set(%q) was accepted", bad)
		}
	}
	if _, err := n.Set(ctx, u.ID, "https://127.0.0.1:9/hook"); err != nil {
		t.Fatal(err)
	}
	if _, err := n.Test(ctx, u.ID, nil); !errors.Is(err, netguard.ErrNotPublic) {
		t.Errorf("private address: %v", err)
	}
}

func TestAnAttemptIsCutOffAtTheTimeout(t *testing.T) {
	n, u := setup(t)
	n.Timeout = 50 * time.Millisecond
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(2 * time.Second) }))
	defer slow.Close()
	n.Set(ctx, u.ID, slow.URL)
	start := time.Now()
	if _, err := n.Test(ctx, u.ID, nil); err == nil || time.Since(start) > time.Second {
		t.Errorf("err = %v after %v", err, time.Since(start))
	}
}

func TestTheSecretIsSealedAndReplacedOnSet(t *testing.T) {
	n, u := setup(t)
	a, _ := n.Set(ctx, u.ID, "https://a.example/hook")
	b, _ := n.Set(ctx, u.ID, "https://a.example/hook")
	if a == b {
		t.Error("saving again must make a new secret")
	}
	w, _ := n.Store.GetWebhook(ctx, u.ID)
	if strings.Contains(string(w.Secret), b) {
		t.Error("the secret is stored in the clear")
	}
	if url, err := n.URL(ctx, u.ID); err != nil || url != "https://a.example/hook" {
		t.Errorf("URL = %q %v", url, err)
	}
}

// safeLog is a log the test may read while the notifier writes to it.
type safeLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *safeLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *safeLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestTheURLIsNotLogged(t *testing.T) {
	n, u := setup(t)
	log := &safeLog{}
	n.Log = slog.New(slog.NewTextHandler(log, nil))
	n.Retry = []time.Duration{}
	dead := httptest.NewServer(nil)
	dead.Close()
	n.Set(ctx, u.ID, dead.URL+"/hook?key=SECRETQ")
	n.Token(u.ID, []byte("a"))
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(log.String(), "webhook dropped") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if out := log.String(); !strings.Contains(out, "webhook dropped") || strings.Contains(out, "SECRETQ") || strings.Contains(out, "/hook") {
		t.Errorf("log:\n%s", out)
	}
}

func TestRetriesRepeatTheSameEvent(t *testing.T) {
	n, u := setup(t)
	r := newReceiver(t, 503, 503, 202)
	n.Set(ctx, u.ID, r.URL)
	n.Token(u.ID, []byte("a"))
	g := r.wait(t, 3)
	if string(g[0].body) != string(g[2].body) || g[0].sig != g[2].sig {
		t.Errorf("a retry is a different event:\n%s\n%s", g[0].body, g[2].body)
	}
	var body map[string]string
	json.Unmarshal(g[0].body, &body)
	if id := body["event_id"]; len(id) != 36 || strings.Count(id, "-") != 4 {
		t.Errorf("event_id %q is not a UUID", id)
	}
}

func TestAPrivateAddressIsNotRetried(t *testing.T) {
	n, u := setup(t)
	log := &safeLog{}
	n.Log = slog.New(slog.NewTextHandler(log, nil))
	n.Guard = &netguard.Guard{}
	n.Retry = []time.Duration{time.Hour}
	n.Set(ctx, u.ID, "https://127.0.0.1:9/hook")
	n.Token(u.ID, []byte("a"))
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(log.String(), "webhook dropped") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(log.String(), "attempts=1") {
		t.Errorf("log:\n%s", log.String())
	}
}

func TestEventsDuringADeliveryBecomeOneMore(t *testing.T) {
	n, u := setup(t)
	release := make(chan struct{})
	var mu sync.Mutex
	count := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		count++
		first := count == 1
		mu.Unlock()
		if first {
			<-release
		}
		w.WriteHeader(202)
	}))
	defer srv.Close()
	n.Set(ctx, u.ID, srv.URL)
	n.Token(u.ID, []byte("a"))
	time.Sleep(80 * time.Millisecond) // the first delivery is now waiting on the receiver
	n.Token(u.ID, []byte("a"))
	time.Sleep(40 * time.Millisecond)
	n.Token(u.ID, []byte("a"))
	time.Sleep(80 * time.Millisecond)
	mu.Lock()
	during := count
	mu.Unlock()
	close(release)
	time.Sleep(200 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if during != 1 || count != 2 {
		t.Errorf("%d requests while the first was in flight, %d in all; want 1 and 2", during, count)
	}
}
