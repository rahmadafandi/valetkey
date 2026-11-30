// Package obsidian reaches each person's Obsidian vault, kept as a git
// repository, through a clone valetkey pulls before reads and pushes after writes.
package obsidian

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	git "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/transport"
	"golang.org/x/crypto/ssh"

	"github.com/rahmadafandi/valetkey/internal/netguard"
	"github.com/rahmadafandi/valetkey/internal/tools"
)

// Obsidian is the integration. Every call for one person runs under that
// person's lock, so only one valetkey process may serve this integration.
type Obsidian struct {
	dir    string // holds one clone per person, named by user ID
	max    int64  // bytes one clone may take
	guard  *netguard.Guard
	maxAge time.Duration // how old a fetch may be before a read fetches again

	// endpoint gives the URL and login go-git uses for a person's vault.
	endpoint func(ctx context.Context, c tools.Creds) (string, transport.AuthMethod, error)

	people sync.Map // user ID -> *person
}

type person struct {
	lock     chan struct{} // holds one token while a call uses the clone
	last     time.Time
	writable *bool     // learned from the last push in this process
	forgot   time.Time // when the person disconnected; older credentials no longer work
}

func New(dir string, maxBytes int64, g *netguard.Guard) *Obsidian {
	o := &Obsidian{dir: dir, max: maxBytes, guard: g, maxAge: 30 * time.Second}
	o.endpoint = o.sshEndpoint
	return o
}

func (o *Obsidian) System() string { return "obsidian" }
func (o *Obsidian) Title() string  { return "Obsidian" }

// Fields lists the repository address so the home page shows Obsidian among
// the systems to connect; the connect page itself is Obsidian's own.
func (o *Obsidian) Fields() []tools.Field {
	return []tools.Field{{Name: "url", Label: "Repository address (SSH)"}}
}

func (o *Obsidian) Validate(context.Context, tools.Creds) error {
	return errors.New("Obsidian is connected on its own page, which hands you a deploy key")
}

func (o *Obsidian) person(user string) *person {
	p, _ := o.people.LoadOrStore(user, &person{lock: make(chan struct{}, 1)})
	return p.(*person)
}

func (o *Obsidian) sshEndpoint(ctx context.Context, c tools.Creds) (string, transport.AuthMethod, error) {
	r := remote{Host: c["host"], Port: c["port"], Path: c["path"]}
	ip, err := o.guard.Resolve(ctx, r.Host)
	if err != nil {
		return "", nil, err
	}
	auth, err := gitAuth(c["private_key"], c["host_key"])
	if err != nil {
		return "", nil, err
	}
	return endpointURL(r, ip), auth, nil
}

// open locks the person's vault and returns their clone. Call unlock when done.
func (o *Obsidian) open(ctx context.Context, c tools.Creds) (r *repo, p *person, unlock func(), err error) {
	user := c["user"]
	if user == "" || c["branch"] == "" {
		return nil, nil, nil, tools.ErrNotConnected
	}
	url, auth, err := o.endpoint(ctx, c)
	if err != nil {
		return nil, nil, nil, explain(err)
	}
	p = o.person(user)
	select {
	case p.lock <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, nil, errors.New("the vault is busy with another call that is still talking to the git host; try again shortly")
	}
	// Credentials loaded before a disconnect must not bring the clone back or push.
	if connected, _ := time.Parse(time.RFC3339Nano, c["connected_at"]); !p.forgot.IsZero() && !connected.After(p.forgot) {
		<-p.lock
		return nil, nil, nil, tools.ErrNotConnected
	}
	r = &repo{dir: filepath.Join(o.dir, user), url: url, auth: auth, branch: c["branch"], max: o.max, last: &p.last}
	return r, p, func() { <-p.lock }, nil
}

// explain turns git and SSH failures into words a person can act on.
func explain(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errHostKeyChanged):
		return errHostKeyChanged
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("the vault is still being prepared or the git host is slow; try again in a minute")
	case errors.Is(err, transport.ErrRepositoryNotFound):
		return errors.New("the repository was not found; check the address")
	case errors.Is(err, transport.ErrAuthenticationRequired), errors.Is(err, transport.ErrAuthorizationFailed),
		strings.Contains(err.Error(), "unable to authenticate"):
		return errors.New("the git host did not accept valetkey's deploy key; add it to the repository's deploy keys")
	}
	return err
}

// Prepare checks the address, reads the host's key and makes a deploy key.
// The result is stored as a pending connection until Finish succeeds.
func (o *Obsidian) Prepare(ctx context.Context, userID, email, addr string) (tools.Creds, error) {
	r, err := parseRemote(strings.TrimSpace(addr))
	if err != nil {
		return nil, err
	}
	key, err := probeHostKey(ctx, o.guard, r)
	if err != nil {
		if errors.Is(err, netguard.ErrNotPublic) {
			return nil, fmt.Errorf("%s is not on the public internet; ask an admin to allow it", r.Host)
		}
		return nil, err
	}
	pinned, err := checkPinned(r.Host, key)
	if err != nil {
		return nil, err
	}
	priv, pub, err := newKeyPair()
	if err != nil {
		return nil, err
	}
	return tools.Creds{
		"url": strings.TrimSpace(addr), "host": r.Host, "port": r.Port, "path": r.Path,
		"private_key": priv, "public_key": pub,
		"host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		"pinned":   fmt.Sprint(pinned), "user": userID, "email": email,
	}, nil
}

// HostKeyFingerprint is what the connect page shows for the person to check.
func HostKeyFingerprint(c tools.Creds) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c["host_key"]))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(k)
}

// Finish signs in with the deploy key, learns the default branch and clones.
// The SSH handshake refuses a host key other than the one Prepare stored.
func (o *Obsidian) Finish(ctx context.Context, pending tools.Creds) (tools.Creds, error) {
	url, auth, err := o.endpoint(ctx, pending)
	if err != nil {
		return nil, explain(err)
	}
	branch, err := defaultBranch(ctx, url, auth)
	if errors.Is(err, errEmptyRepo) {
		// A new vault: make the first commit, then connect as usual.
		if err := seed(ctx, url, auth, pending["email"]); err != nil {
			return nil, explain(err)
		}
		branch, err = defaultBranch(ctx, url, auth)
	}
	if err != nil {
		return nil, explain(err)
	}
	c := tools.Creds{}
	for k, v := range pending {
		c[k] = v
	}
	c["branch"] = branch
	c["connected_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	r, p, unlock, err := o.open(ctx, c)
	if err != nil {
		return nil, err
	}
	defer unlock()
	os.RemoveAll(r.dir) // a clone left by an earlier connection may be of another repository
	p.last = time.Time{}
	if err := r.ensure(ctx); err != nil {
		return nil, explain(err)
	}
	return c, nil
}

// Forget removes the person's clone.
func (o *Obsidian) Forget(userID string) error {
	p := o.person(userID)
	p.lock <- struct{}{}
	defer func() { <-p.lock }()
	p.last, p.writable, p.forgot = time.Time{}, nil, time.Now()
	return os.RemoveAll(filepath.Join(o.dir, userID))
}

// Status reports, for the connect page, when the clone was last brought up to
// date, the commit it is at, and whether a push in this process succeeded
// (true), was denied (false) or has not happened (nil).
func (o *Obsidian) Status(userID string) (lastSync time.Time, commit string, writable *bool) {
	p := o.person(userID)
	select {
	case p.lock <- struct{}{}:
		defer func() { <-p.lock }()
	default:
		return time.Time{}, "", nil // a call is using the vault; the page shows nothing rather than wait
	}
	if g, err := git.PlainOpen(filepath.Join(o.dir, userID)); err == nil {
		if h, err := g.Head(); err == nil {
			commit = h.Hash().String()[:7]
		}
	}
	return p.last, commit, p.writable
}
