package web

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rahmadafandi/valetkey/internal/tools"
)

type fakeObsidian struct {
	finishErr error
	forgot    []string
}

func (f *fakeObsidian) Prepare(_ context.Context, userID, email, addr string) (tools.Creds, error) {
	if !strings.HasPrefix(addr, "git@") {
		return nil, errors.New("expected an SSH repository address")
	}
	return tools.Creds{"url": addr, "user": userID, "email": email, "public_key": "ssh-ed25519 AAAAFAKE valetkey",
		"host_key": "ssh-ed25519 AAAAHOST", "pinned": "true", "host": "github.com"}, nil
}

func (f *fakeObsidian) Finish(_ context.Context, pending tools.Creds) (tools.Creds, error) {
	if f.finishErr != nil {
		return nil, f.finishErr
	}
	c := tools.Creds{"branch": "main"}
	for k, v := range pending {
		c[k] = v
	}
	return c, nil
}

func (f *fakeObsidian) Forget(userID string) error { f.forgot = append(f.forgot, userID); return nil }

func (f *fakeObsidian) Status(string) (time.Time, string, *bool) { return time.Time{}, "abc1234", nil }

func TestObsidianConnectFlow(t *testing.T) {
	e := newEnv(t)
	fo := &fakeObsidian{}
	e.web.Obsidian = fo
	ctx := context.Background()

	if code, body := e.get(t, "/connect/obsidian", true); code != 200 || !strings.Contains(body, `name="url"`) {
		t.Fatalf("GET: %d\n%s", code, body)
	}
	if code, _ := e.post(t, "/connect/obsidian", url.Values{"action": {"prepare"}, "url": {"git@github.com:me/vault.git"}}, ""); code != 403 {
		t.Fatalf("POST without Origin: %d", code)
	}
	if code, body := e.post(t, "/connect/obsidian", url.Values{"action": {"prepare"}, "url": {"https://github.com/me/vault"}}, e.url); code != 400 || !strings.Contains(body, "SSH repository address") {
		t.Fatalf("bad address: %d\n%s", code, body)
	}
	if code, _ := e.post(t, "/connect/obsidian", url.Values{"action": {"prepare"}, "url": {"git@github.com:me/vault.git"}}, e.url); code != 303 {
		t.Fatalf("prepare: %d", code)
	}
	_, body := e.get(t, "/connect/obsidian", true)
	if !strings.Contains(body, "ssh-ed25519 AAAAFAKE valetkey") {
		t.Fatalf("pending page lacks the public key:\n%s", body)
	}
	if conn, _ := e.creds.Connected(ctx, e.user.ID); conn["obsidian"] {
		t.Fatal("a pending connection counts as connected")
	}

	fo.finishErr = errors.New("the git host did not accept valetkey's deploy key")
	if code, body := e.post(t, "/connect/obsidian", url.Values{"action": {"finish"}}, e.url); code != 400 || !strings.Contains(body, "did not accept") {
		t.Fatalf("failed finish: %d\n%s", code, body)
	}
	if _, err := e.creds.Load(ctx, e.user.ID, "obsidian-pending"); err != nil {
		t.Fatal("a failed finish dropped the pending connection")
	}

	fo.finishErr = nil
	if code, _ := e.post(t, "/connect/obsidian", url.Values{"action": {"finish"}}, e.url); code != 303 {
		t.Fatalf("finish: %d", code)
	}
	conn, _ := e.creds.Connected(ctx, e.user.ID)
	if !conn["obsidian"] || conn["obsidian-pending"] {
		t.Fatalf("after finish: %v", conn)
	}
	if _, body := e.get(t, "/connect/obsidian", true); !strings.Contains(body, "main") || !strings.Contains(body, "abc1234") {
		t.Fatalf("connected page:\n%s", body)
	}

	if code, body := e.post(t, "/connect/obsidian", url.Values{"action": {"disconnect"}}, e.url); code != 200 || !strings.Contains(body, "deploy key") {
		t.Fatalf("disconnect: %d\n%s", code, body)
	}
	if conn, _ := e.creds.Connected(ctx, e.user.ID); conn["obsidian"] || len(fo.forgot) != 1 {
		t.Fatalf("after disconnect: %v forgot=%v", conn, fo.forgot)
	}
}
