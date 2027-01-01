package s3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/fkadusei/agent-warden/internal/checkpoint"
	"github.com/fkadusei/agent-warden/internal/composite"
	"github.com/fkadusei/agent-warden/internal/receipt"
)

// ErrUnreadable marks a store that could not be read at all, as opposed to one
// whose contents break ADR-0017's rules.
var ErrUnreadable = errors.New("s3: anchor store unreadable")

// VerifyOptions say how to check a chain's checkpoints in the store.
type VerifyOptions struct {
	Prefix, ChainID string
	// Now is when retention must still be running.
	Now time.Time
	// Skew is how much later than the store's own time a checkpoint may say it
	// was made.
	Skew time.Duration
	// Resolve returns the key a checkpoint's kid names.
	Resolve func(kid string) (*composite.PublicKey, error)
	// FileLines are the anchor file's checkpoint lines by size. Where the store
	// holds the same size, the bytes must be the same.
	FileLines map[int64][]byte
}

// Verify reads and checks the store's checkpoints for a chain:
//
//   - ADR-0017's store rules, applied by Read;
//   - each line's signature, chain and order, as for the file anchor;
//   - each object's name matches the size of the checkpoint it holds;
//   - no checkpoint claims a time later than the store received it, beyond Skew;
//   - every size the file anchor also holds has the same bytes in both.
//
// It returns the checkpoints and, alongside each, what the store says about it.
// A store that cannot be read returns an error wrapping ErrUnreadable.
func Verify(ctx context.Context, c *Client, o VerifyOptions) ([]*checkpoint.Checkpoint, []Anchored, *Notices, error) {
	stored, notices, err := Read(ctx, c, o.Prefix, o.ChainID, o.Now)
	switch {
	case errors.Is(err, ErrNotLocked), errors.Is(err, ErrRewritten), errors.Is(err, ErrStray):
		return nil, nil, nil, err
	case err != nil:
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrUnreadable, err)
	}
	var joined bytes.Buffer
	for _, a := range stored {
		joined.Write(a.Line)
		joined.WriteByte('\n')
	}
	cps, err := checkpoint.ReadVerified(&joined, o.ChainID, o.Resolve)
	if err != nil {
		return nil, nil, nil, err
	}
	for i, cp := range cps {
		a := stored[i]
		if cp.Size != a.Size {
			return nil, nil, nil, fmt.Errorf("%s holds a checkpoint of size %d", a.Object, cp.Size)
		}
		made, err := time.Parse(receipt.TimeFormat, cp.TS)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("%s: checkpoint time %q", a.Object, cp.TS)
		}
		if made.After(a.StoredAt.Add(o.Skew)) {
			return nil, nil, nil, fmt.Errorf("%s says it was made at %s, but the store received it at %s",
				a.Object, cp.TS, a.StoredAt.UTC().Format(time.RFC3339))
		}
		if line, ok := o.FileLines[cp.Size]; ok && !bytes.Equal(line, a.Line) {
			return nil, nil, nil, fmt.Errorf("the anchor file and %s hold different checkpoints of size %d", a.Object, cp.Size)
		}
	}
	return cps, stored, notices, nil
}

// Unanchored is how many of a log's receipts come after the store's newest
// checkpoint: the part of the log the store says nothing about.
func Unanchored(receipts int64, stored []Anchored) int64 {
	if n := len(stored); n > 0 {
		return receipts - stored[n-1].Size
	}
	return receipts
}
