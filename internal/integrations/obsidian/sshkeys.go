package obsidian

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	gitssh "github.com/go-git/go-git/v5/plumbing/transport/ssh"
	"golang.org/x/crypto/ssh"

	"github.com/rahmadafandi/valetkey/internal/netguard"
)

func init() {
	// A ~/.ssh/config on the server must not rewrite the host or port valetkey checked.
	gitssh.DefaultSSHConfig = nil
}

// remote is a repository address valetkey accepts: SSH, user git.
type remote struct{ Host, Port, Path string }

var scpRe = regexp.MustCompile(`^git@([A-Za-z0-9.-]+):([^\s:]+)$`)

func parseRemote(addr string) (remote, error) {
	bad := fmt.Errorf("expected an SSH repository address such as git@github.com:you/vault.git or ssh://git@host[:port]/path; got %q", addr)
	if m := scpRe.FindStringSubmatch(addr); m != nil {
		return remote{Host: m[1], Port: "22", Path: m[2]}, nil
	}
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "ssh" || u.Hostname() == "" || strings.ContainsAny(addr, " \t\n") {
		return remote{}, bad
	}
	if u.User != nil && u.User.Username() != "git" {
		return remote{}, bad
	}
	if _, set := u.User.Password(); u.User != nil && set {
		return remote{}, bad
	}
	p := strings.TrimPrefix(u.Path, "/")
	if p == "" {
		return remote{}, bad
	}
	port := u.Port()
	if port == "" {
		port = "22"
	}
	return remote{Host: u.Hostname(), Port: port, Path: p}, nil
}

// newKeyPair makes the deploy key valetkey keeps for one vault.
func newKeyPair() (privatePEM, authorizedKey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return "", "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " valetkey"
	return string(pem.EncodeToMemory(block)), line, nil
}

var errProbed = errors.New("host key recorded")

// probeHostKey reads the host key r presents, connecting only to an address netguard accepts.
func probeHostKey(ctx context.Context, g *netguard.Guard, r remote) (ssh.PublicKey, error) {
	ip, err := g.Resolve(ctx, r.Host)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), r.Port))
	if err != nil {
		return nil, fmt.Errorf("could not reach %s: %w", r.Host, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	var key ssh.PublicKey
	cfg := &ssh.ClientConfig{User: "git", HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
		key = k
		return errProbed
	}}
	if _, _, _, err := ssh.NewClientConn(conn, r.Host, cfg); key == nil {
		return nil, fmt.Errorf("could not read the SSH host key of %s: %w", r.Host, err)
	}
	return key, nil
}

// pinnedHosts are the published SHA-256 host key fingerprints of the big git hosts.
// Sources, copied 2026-11-30:
//   - github.com: https://api.github.com/meta (ssh_key_fingerprints), as listed on
//     https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
//   - gitlab.com: https://docs.gitlab.com/user/gitlab_com/#ssh-host-keys-fingerprints
//   - bitbucket.org: https://bitbucket.org/site/ssh (Bitbucket's published known_hosts)
var pinnedHosts = map[string][]string{
	"github.com": {
		"SHA256:p2QAMXNIC1TJYWeIOttrVc98/R1BUFWu3/LiyKgUfQM",
		"SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU",
		"SHA256:uNiVztksCsDhcc0u9e8BujQXVUpKZIDTMczCvj3tD2s",
	},
	"gitlab.com": {
		"SHA256:eUXGGm1YGsMAS7vkcx6JOJdOGHPem5gQp4taiCfCLB8",
		"SHA256:HbW3g8zUjNSksFbqTiUWPWg2Bq1x8xdGUrliXFzSnUw",
		"SHA256:ROQFvPThGrW4RuWLoL9tq9I9zJ42fK4XywyRtbOz/EQ",
	},
	"bitbucket.org": {
		"SHA256:46OSHA1Rmj8E8ERTC6xkNcmGOw9oFxYr0WF6zWW8l1E",
		"SHA256:FC73VB6C4OQLSCrjEayhMp9UMxS97caD/Yyi2bhW/J0",
		"SHA256:ybgmFkzwOSotHTHLJgHO0QN8L0xErw6vd0VhFA9m3SM",
	},
}

// checkPinned refuses a key for a pinned host that the host never published.
// Other hosts are trusted on first use: pinned is false.
func checkPinned(host string, key ssh.PublicKey) (pinned bool, err error) {
	fps, ok := pinnedHosts[strings.ToLower(host)]
	if !ok {
		return false, nil
	}
	if fp := ssh.FingerprintSHA256(key); !slices.Contains(fps, fp) {
		return true, fmt.Errorf("%s presented host key %s, which is not one %s publishes; valetkey will not connect", host, fp, host)
	}
	return true, nil
}

var errHostKeyChanged = errors.New("the git host's SSH host key changed since this vault was connected; disconnect and connect again if the change is expected")

// gitAuth signs in with the vault's deploy key and accepts only the host key stored at connect time.
func gitAuth(privatePEM, hostKey string) (*gitssh.PublicKeys, error) {
	auth, err := gitssh.NewPublicKeys("git", []byte(privatePEM), "")
	if err != nil {
		return nil, err
	}
	stored, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
	if err != nil {
		return nil, fmt.Errorf("stored host key: %w", err)
	}
	want := stored.Marshal()
	auth.HostKeyCallback = func(_ string, _ net.Addr, k ssh.PublicKey) error {
		if !bytes.Equal(k.Marshal(), want) {
			return errHostKeyChanged
		}
		return nil
	}
	return auth, nil
}

// endpointURL is the address go-git dials: the IP netguard checked, so no second lookup happens.
func endpointURL(r remote, ip netip.Addr) string {
	return "ssh://git@" + net.JoinHostPort(ip.String(), r.Port) + "/" + r.Path
}
