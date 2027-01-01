// Package anchoring signs checkpoints over the receipt log as it grows and
// publishes them: always to the anchor file, and to the timestamp authority
// (ADR-0014) and the write-once object store (ADR-0017) when they are
// configured. None of it ever holds up a tool call: an authority or a store
// that is down costs evidence, which is reported, not availability.
package anchoring

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/fkadusei/agent-warden/internal/anchor/s3"
	"github.com/fkadusei/agent-warden/internal/checkpoint"
	"github.com/fkadusei/agent-warden/internal/composite"
	"github.com/fkadusei/agent-warden/internal/receipt"
	"github.com/fkadusei/agent-warden/internal/store"
	"github.com/fkadusei/agent-warden/internal/tsa"
)

// MaxBackoff caps the wait between attempts to reach the anchor store.
const MaxBackoff = 5 * time.Minute

// Config is what a Checkpointer works over.
type Config struct {
	Store        *store.Store
	Key          composite.Signer
	Kid, ChainID string
	// AnchorPath is the anchor file checkpoints are appended to.
	AnchorPath string
	Policy     checkpoint.Policy
	// Resolve returns the key a kid names, for reading back the anchor file: a
	// rotated chain's older checkpoints were signed by the keys it used then
	// (ADR-0016). When nil, only Kid is known, with Key's public half.
	Resolve func(kid string) (*composite.PublicKey, error)

	// Stamp, when set, timestamps each anchored checkpoint; Tokens is the file
	// the timestamps are appended to.
	Stamp  *tsa.Client
	Tokens string

	// External, when set, is the write-once object store, and ExternalTimeout
	// bounds each attempt to reach it.
	External        checkpoint.Anchor
	ExternalTimeout time.Duration

	// Out carries warnings. Now is the clock; nil means time.Now.
	Out io.Writer
	Now func() time.Time
}

// Status is what the checkpointer has done so far.
type Status struct {
	// Anchored is the size of the newest checkpoint in the anchor file.
	Anchored int64
	// Pending is the size of the newest checkpoint the store has not accepted
	// yet, or 0 when it is up to date.
	Pending int64
	// Failures counts attempts to reach the store since it last answered, and
	// NextTry is when the next attempt is due.
	Failures int
	NextTry  time.Time
}

// Checkpointer signs and anchors checkpoints.
type Checkpointer struct {
	cfg Config
	now func() time.Time

	mu       sync.Mutex
	lastSize int64
	lastAt   time.Time
	// pending is the newest checkpoint the store has not accepted; failures and
	// nextTry pace the retries.
	pending  *signed
	failures int
	nextTry  time.Time
}

type signed struct {
	c *checkpoint.Checkpoint
	s *receipt.Signed
}

// New opens a checkpointer, picking up where the anchor file left off.
func New(cfg Config) (*Checkpointer, error) {
	if cfg.Out == nil {
		cfg.Out = io.Discard
	}
	c := &Checkpointer{cfg: cfg, now: cfg.Now}
	if c.now == nil {
		c.now = time.Now
	}
	c.lastAt = c.now()
	data, err := os.ReadFile(cfg.AnchorPath)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	resolve := cfg.Resolve
	if resolve == nil {
		resolve = func(kid string) (*composite.PublicKey, error) {
			if kid == cfg.Kid {
				return cfg.Key.Public(), nil
			}
			return nil, fmt.Errorf("unknown key %q", kid)
		}
	}
	cps, err := checkpoint.ReadVerified(bytes.NewReader(data), cfg.ChainID, resolve)
	if err != nil {
		return nil, fmt.Errorf("existing anchor: %w", err)
	}
	if len(cps) > 0 {
		c.lastSize = cps[len(cps)-1].Size
		// The newest file-anchored checkpoint may never have reached the store,
		// for example if Warden stopped while the store was down. Offering it
		// again is safe: the store keeps one copy of identical bytes.
		if cfg.External != nil {
			lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
			last, err := receipt.ParseLine(lines[len(lines)-1])
			if err != nil {
				return nil, fmt.Errorf("existing anchor: %w", err)
			}
			c.pending = &signed{cps[len(cps)-1], last}
		}
	}
	return c, nil
}

// Run checkpoints every second until ctx ends.
func (c *Checkpointer) Run(ctx context.Context) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := c.Checkpoint(ctx, false); err != nil {
				fmt.Fprintf(c.cfg.Out, "checkpoint failed: %v\n", err)
			}
		}
	}
}

// Checkpoint signs and anchors a checkpoint when one is due (always, when
// force is set and the log has grown), then offers the newest checkpoint to the
// anchor store if it has not accepted it yet. force also ignores the wait
// between attempts, for the final attempt at shutdown.
func (c *Checkpointer) Checkpoint(ctx context.Context, force bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	err := c.checkpointLocked(ctx, force)
	c.anchorExternally(ctx, force)
	return err
}

// Status reports what has been anchored and what is still waiting.
func (c *Checkpointer) Status() Status {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := Status{Anchored: c.lastSize, Failures: c.failures, NextTry: c.nextTry}
	if c.pending != nil {
		st.Pending = c.pending.c.Size
	}
	return st
}

func (c *Checkpointer) checkpointLocked(ctx context.Context, force bool) error {
	size := c.cfg.Store.Next()
	now := c.now()
	if size == 0 || size <= c.lastSize || (!force && !c.cfg.Policy.Due(c.lastSize, size, c.lastAt, now)) {
		return nil
	}
	var buf bytes.Buffer
	if err := c.cfg.Store.Export(ctx, &buf); err != nil {
		return err
	}
	b := checkpoint.NewBuilder(c.cfg.ChainID)
	for _, line := range bytes.Split(bytes.TrimSuffix(buf.Bytes(), []byte("\n")), []byte("\n")) {
		b.Add(line)
	}
	cp, err := b.Checkpoint(now.UTC().Format(receipt.TimeFormat))
	if err != nil {
		return err
	}
	s, err := checkpoint.Sign(c.cfg.Key, c.cfg.Kid, cp)
	if err != nil {
		return err
	}
	if err := (checkpoint.FileAnchor{Path: c.cfg.AnchorPath}).Publish(ctx, cp, s); err != nil {
		return err
	}
	c.lastSize, c.lastAt = cp.Size, now
	if c.cfg.External != nil {
		// The newer checkpoint covers everything a pending older one did.
		c.pending = &signed{cp, s}
	}
	if c.cfg.Stamp != nil {
		// The checkpoint is already anchored; a timestamp is extra evidence about
		// when, so an authority that is down never stops Warden (ADR-0014).
		if err := c.timestamp(ctx, s); err != nil {
			fmt.Fprintf(c.cfg.Out, "timestamp failed (the checkpoint is anchored): %v\n", err)
		}
	}
	return nil
}

// anchorExternally offers the pending checkpoint to the anchor store. A failure
// is reported and retried with growing waits. A store holding a different
// checkpoint of the same size is a fork or tampering: it is reported loudly and
// not retried, since a later checkpoint is the only thing that can be anchored
// instead.
func (c *Checkpointer) anchorExternally(ctx context.Context, force bool) {
	now := c.now()
	if c.cfg.External == nil || c.pending == nil || (!force && now.Before(c.nextTry)) {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, c.cfg.ExternalTimeout)
	defer cancel()
	p := c.pending
	err := c.cfg.External.Publish(ctx, p.c, p.s)
	switch {
	case err == nil:
		if c.failures > 0 {
			fmt.Fprintf(c.cfg.Out, "anchor store reached: checkpoint at size %d anchored after %d failed attempts\n",
				p.c.Size, c.failures)
		}
		c.pending, c.failures, c.nextTry = nil, 0, time.Time{}
	case errors.Is(err, s3.ErrConflict):
		fmt.Fprintf(c.cfg.Out, "WARNING: the anchor store already holds a different checkpoint at size %d. "+
			"The chain may have been forked or the store written by someone else: %v\n", p.c.Size, err)
		c.pending, c.failures, c.nextTry = nil, 0, time.Time{}
	default:
		c.failures++
		wait := min(time.Second<<min(c.failures, 9), MaxBackoff)
		c.nextTry = now.Add(wait)
		fmt.Fprintf(c.cfg.Out, "anchor store unreachable (attempt %d, next in %s; calls are not affected): %v\n",
			c.failures, wait, err)
	}
}

// timestamp asks the configured authority to stamp the exact bytes just anchored.
func (c *Checkpointer) timestamp(ctx context.Context, s *receipt.Signed) error {
	line, err := s.Line()
	if err != nil {
		return err
	}
	token, err := c.cfg.Stamp.Stamp(ctx, line)
	if err != nil {
		return err
	}
	return tsa.AppendToken(c.cfg.Tokens, line, token)
}
