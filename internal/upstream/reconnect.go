package upstream

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// connectTimeout limits one attempt to connect again.
	connectTimeout = 30 * time.Second
	// A server that keeps stopping is started at most this often: the wait doubles from
	// the first value to the last, and is forgotten once a connection lasts that long.
	firstWait = time.Second
	lastWait  = time.Minute
	// lossGrace is how long to wait for a failed request to show as a lost connection.
	lossGrace = time.Second
)

// link is one connection. lost is closed when it ends, for whatever reason.
type link struct {
	session *mcp.ClientSession
	opened  time.Time
	lost    chan struct{}
}

func newLink(s *mcp.ClientSession) *link {
	l := &link{session: s, opened: time.Now(), lost: make(chan struct{})}
	go func() {
		s.Wait()
		close(l.lost)
		s.Close() // releases what is left of it, such as an exited process
	}()
	return l
}

func (l *link) isLost() bool {
	select {
	case <-l.lost:
		return true
	default:
		return false
	}
}

// lostAfter reports whether the connection is lost, given that a request on it failed
// with err. The end of the connection can show slightly later than the failure.
func (l *link) lostAfter(ctx context.Context, err error) bool {
	var answered *jsonrpc.Error
	if errors.As(err, &answered) {
		return l.isLost() // the server refused the request, so it was reached
	}
	t := time.NewTimer(lossGrace)
	defer t.Stop()
	select {
	case <-l.lost:
		return true
	case <-ctx.Done():
	case <-t.C:
	}
	return false
}

// conn is the connection to one server, replaced when it is lost.
type conn struct {
	server Server

	opening sync.Mutex // held while connecting again, so one attempt serves every caller

	mu     sync.Mutex // guards the fields below
	link   *link      // nil after a failed attempt
	closed bool

	// Used only while holding opening.
	wait      time.Duration
	notBefore time.Time
}

func (c *conn) current() *link {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.link
}

func (c *conn) close() error {
	c.mu.Lock()
	l := c.link
	c.link, c.closed = nil, true
	c.mu.Unlock()
	if l == nil || l.isLost() {
		return nil
	}
	return l.session.Close()
}

// OnReconnect sets a function to call after each attempt to replace a lost connection,
// with the error if the attempt failed.
func (u *Upstream) OnReconnect(f func(server string, err error)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.onReconnect = f
}

// connected returns the server's connection, opening a new one if it is lost.
func (u *Upstream) connected(ctx context.Context, c *conn) (*link, error) {
	if l := c.current(); l != nil && !l.isLost() {
		return l, nil
	}
	c.opening.Lock()
	defer c.opening.Unlock()
	old := c.current()
	if old != nil && !old.isLost() {
		return old, nil // another caller replaced it
	}
	now := time.Now()
	if old != nil && now.Sub(old.opened) >= lastWait {
		c.wait, c.notBefore = 0, time.Time{}
	}
	if now.Before(c.notBefore) {
		return nil, fmt.Errorf("upstream: %s stopped; next attempt to connect in %s",
			c.server.Name, c.notBefore.Sub(now).Round(100*time.Millisecond))
	}
	c.wait = min(max(2*c.wait, firstWait), lastWait)

	// The attempt serves other callers too, so it outlives the one that made it.
	openCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), connectTimeout)
	defer cancel()
	l, err := u.open(openCtx, c.server)
	c.notBefore = time.Now().Add(c.wait)

	c.mu.Lock()
	closed := c.closed
	if !closed {
		c.link = l
	}
	c.mu.Unlock()
	if closed {
		if l != nil {
			l.session.Close()
		}
		return nil, fmt.Errorf("upstream: %s: closed", c.server.Name)
	}
	u.mu.Lock()
	notify := u.onReconnect
	u.mu.Unlock()
	if notify != nil {
		notify(c.server.Name, err)
	}
	if err != nil {
		return nil, err
	}
	return l, nil
}
