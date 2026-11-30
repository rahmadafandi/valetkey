package obsidian

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rahmadafandi/valetkey/internal/netguard"
)

func TestParseRemote(t *testing.T) {
	ok := map[string]remote{
		"git@github.com:paduka/vault.git":               {Host: "github.com", Port: "22", Path: "paduka/vault.git"},
		"ssh://git@git.example.com:2222/team/vault.git": {Host: "git.example.com", Port: "2222", Path: "team/vault.git"},
		"ssh://git.example.com/team/vault.git":          {Host: "git.example.com", Port: "22", Path: "team/vault.git"},
	}
	for in, want := range ok {
		got, err := parseRemote(in)
		if err != nil || got != want {
			t.Errorf("parseRemote(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"https://github.com/a/b.git", "root@host:a.git", "github.com:a.git", "file:///x",
		"git@host:", "ssh://root@host/a.git", "ssh://git@host", "git@:a.git", "git@host:a.git extra"} {
		if _, err := parseRemote(in); err == nil {
			t.Errorf("parseRemote(%q) accepted", in)
		}
	}
}

func TestKeyPair(t *testing.T) {
	priv, pub, err := newKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pub, "ssh-ed25519 ") || !strings.HasSuffix(pub, " valetkey") || strings.Contains(pub, "\n") {
		t.Fatalf("authorized key %q", pub)
	}
	signer, err := ssh.ParsePrivateKey([]byte(priv))
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		t.Fatal(err)
	}
	if string(signer.PublicKey().Marshal()) != string(parsed.Marshal()) {
		t.Fatal("public key does not belong to the private key")
	}
}

// sshServer accepts SSH handshakes on 127.0.0.1 with the given host key.
func sshServer(t *testing.T, host ssh.Signer) (port string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(host)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				ssh.NewServerConn(c, cfg)
			}()
		}
	}()
	_, port, _ = net.SplitHostPort(ln.Addr().String())
	return port
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestProbeHostKey(t *testing.T) {
	host := newSigner(t)
	port := sshServer(t, host)
	ctx := context.Background()
	g := &netguard.Guard{AllowHosts: []string{"127.0.0.1"}}
	key, err := probeHostKey(ctx, g, remote{Host: "127.0.0.1", Port: port, Path: "a.git"})
	if err != nil {
		t.Fatal(err)
	}
	if ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(host.PublicKey()) {
		t.Fatal("probed key differs from the server's")
	}
	if _, err := probeHostKey(ctx, &netguard.Guard{}, remote{Host: "127.0.0.1", Port: port}); !errors.Is(err, netguard.ErrNotPublic) {
		t.Fatalf("loopback without allow list: %v", err)
	}
}

func TestCheckPinned(t *testing.T) {
	k := newSigner(t).PublicKey()
	if _, err := checkPinned("github.com", k); err == nil {
		t.Fatal("an unknown key for github.com was accepted")
	}
	if pinned, err := checkPinned("git.example.com", k); pinned || err != nil {
		t.Fatalf("other host: pinned=%v err=%v", pinned, err)
	}
	if got := pinnedHosts["github.com"]; len(got) != 3 {
		t.Fatalf("github.com fingerprints: %v", got)
	}
}

func TestHostKeyChanged(t *testing.T) {
	stored := newSigner(t)
	port := sshServer(t, newSigner(t)) // the server now presents another key
	priv, _, _ := newKeyPair()
	auth, err := gitAuth(priv, string(ssh.MarshalAuthorizedKey(stored.PublicKey())))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := auth.ClientConfig()
	if err != nil {
		t.Fatal(err)
	}
	_, err = ssh.Dial("tcp", "127.0.0.1:"+port, cfg)
	if !errors.Is(err, errHostKeyChanged) {
		t.Fatalf("got %v, want errHostKeyChanged", err)
	}
	if !strings.Contains(err.Error(), "host key changed") {
		t.Fatalf("message %q does not say the host key changed", err)
	}
}

func TestEndpointURL(t *testing.T) {
	r := remote{Host: "github.com", Port: "22", Path: "paduka/vault.git"}
	if got := endpointURL(r, netip.MustParseAddr("140.82.112.3")); got != "ssh://git@140.82.112.3:22/paduka/vault.git" {
		t.Fatal(got)
	}
	if got := endpointURL(r, netip.MustParseAddr("2001:db8::1")); got != "ssh://git@[2001:db8::1]:22/paduka/vault.git" {
		t.Fatal(got)
	}
}
