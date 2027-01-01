package anchoring_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fkadusei/agent-warden/internal/anchor/s3"
	"github.com/fkadusei/agent-warden/internal/anchor/s3/s3fake"
	"github.com/fkadusei/agent-warden/internal/anchoring"
	"github.com/fkadusei/agent-warden/internal/checkpoint"
	"github.com/fkadusei/agent-warden/internal/composite"
	"github.com/fkadusei/agent-warden/internal/digest"
	"github.com/fkadusei/agent-warden/internal/receipt"
	"github.com/fkadusei/agent-warden/internal/store"
)

const (
	kid     = "test-e1"
	chainID = "anchoring-test"
	prefix  = "warden"
)

// Synthetic credentials for the in-process store only.
var creds = s3.Credentials{AccessKeyID: "WARDENTESTKEY", SecretAccessKey: "warden-test-secret-not-real"}

// clock is a settable time source.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }

type fixture struct {
	t      *testing.T
	dir    string
	key    *composite.PrivateKey
	st     *store.Store
	fake   *s3fake.Server
	client *s3.Client
	clock  *clock
	out    bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	key, err := composite.MLDSA65Ed25519.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, dir: t.TempDir(), key: key, clock: &clock{t: time.Now()}}
	f.fake = s3fake.New("anchors", "eu-west-1", creds)
	srv := httptest.NewServer(f.fake)
	t.Cleanup(srv.Close)
	f.client = &s3.Client{Endpoint: srv.URL, Region: "eu-west-1", Bucket: "anchors", PathStyle: true, Creds: creds}
	f.open()
	return f
}

// open opens the log, as Warden does when it starts.
func (f *fixture) open() {
	f.t.Helper()
	if f.st != nil {
		f.st.Close()
	}
	st, err := store.Open(filepath.Join(f.dir, "receipts.db"), f.key, kid, chainID)
	if err != nil {
		f.t.Fatal(err)
	}
	f.st = st
	f.t.Cleanup(func() { st.Close() })
}

func (f *fixture) checkpointer() *anchoring.Checkpointer {
	f.t.Helper()
	c, err := anchoring.New(anchoring.Config{
		Store: f.st, Key: f.key, Kid: kid, ChainID: chainID, AnchorPath: filepath.Join(f.dir, "anchor.jsonl"),
		Policy:          checkpoint.Policy{Every: 1000, Interval: time.Hour},
		External:        &s3.Anchor{Client: f.client, Prefix: prefix, ChainID: chainID, Retention: 30 * 24 * time.Hour},
		ExternalTimeout: 5 * time.Second, Out: &f.out, Now: f.clock.Now,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	return c
}

func (f *fixture) append(n int) {
	f.t.Helper()
	for range n {
		seq := f.st.Next()
		tool := fmt.Sprintf("crm.lookup-%d", seq)
		if _, err := f.st.Append(context.Background(), &receipt.Receipt{
			V: receipt.Version, Domain: receipt.Domain, TS: time.Now().UTC().Format(receipt.TimeFormat),
			Type: receipt.TypeDecision, TaskID: "t1",
			Actor: &receipt.Actor{Agent: "support-agent-7", Principal: "alice@tenant-a"},
			Call: &receipt.Call{Tool: tool, Manifest: digest.SHA256([]byte(tool)),
				ArgsCommitment: digest.SHA256([]byte(tool))},
			Decision: &receipt.Decision{Result: receipt.Deny, PolicyRevision: digest.SHA256([]byte("p1"))},
		}); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *fixture) anchorLines() [][]byte {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "anchor.jsonl"))
	if err != nil {
		f.t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSpace(data), []byte("\n"))
}

// requireStored checks that the store holds exactly line for size.
func (f *fixture) requireStored(size int64, line []byte) {
	f.t.Helper()
	obj, err := f.client.Get(context.Background(), s3.ObjectName(prefix, chainID, size), "")
	if err != nil {
		f.t.Fatalf("checkpoint %d not in the store: %v", size, err)
	}
	if !bytes.Equal(obj.Body, line) {
		f.t.Fatalf("store holds %q for size %d, file anchor holds %q", obj.Body, size, line)
	}
}

func tick(t *testing.T, c *anchoring.Checkpointer, force bool) {
	t.Helper()
	if err := c.Checkpoint(context.Background(), force); err != nil {
		t.Fatal(err)
	}
}

// A store that is down costs evidence, never availability: checkpoints keep
// going to the file anchor, retries wait, and the newest checkpoint lands when
// the store returns, even if the log has gone quiet.
func TestAnUnreachableStoreNeverStopsCheckpointing(t *testing.T) {
	f := newFixture(t)
	c := f.checkpointer()

	f.fake.SetDown(true)
	f.append(3)
	if err := c.Checkpoint(context.Background(), true); err != nil {
		t.Fatalf("a store that is down failed the checkpoint: %v", err)
	}
	if len(f.anchorLines()) != 1 {
		t.Fatal("the file anchor did not get the checkpoint")
	}
	if !strings.Contains(f.out.String(), "anchor store unreachable (attempt 1") {
		t.Fatalf("output:\n%s", f.out.String())
	}
	// The next tick is inside the wait, so it does not try again.
	tick(t, c, false)
	if st := c.Status(); st.Failures != 1 {
		t.Fatalf("%d attempts, want 1 while waiting", st.Failures)
	}
	// The log grows while the store is down: the newer checkpoint replaces the
	// pending one, since it covers everything the older one did.
	f.append(2)
	tick(t, c, true)
	if st := c.Status(); st.Pending != 5 || st.Anchored != 5 {
		t.Fatalf("status %+v, want size 5 anchored and pending", st)
	}

	f.fake.SetDown(false)
	f.clock.Set(c.Status().NextTry) // the wait has passed
	tick(t, c, false)
	if st := c.Status(); st.Pending != 0 || st.Failures != 0 {
		t.Fatalf("status %+v after the store returned, want nothing pending", st)
	}
	f.requireStored(5, f.anchorLines()[1])
	if !strings.Contains(f.out.String(), "checkpoint at size 5 anchored after 2 failed attempts") {
		t.Fatalf("output:\n%s", f.out.String())
	}
}

func TestBackoffGrowsAndIsCapped(t *testing.T) {
	f := newFixture(t)
	c := f.checkpointer()
	f.fake.SetDown(true)
	f.append(1)
	tick(t, c, true)
	var last time.Duration
	for range 12 {
		now := c.Status().NextTry
		f.clock.Set(now)
		tick(t, c, false)
		wait := c.Status().NextTry.Sub(now)
		if wait <= last && wait < anchoring.MaxBackoff {
			t.Fatalf("wait %s did not grow from %s", wait, last)
		}
		last = wait
	}
	if last != anchoring.MaxBackoff {
		t.Fatalf("wait settled at %s, want %s", last, anchoring.MaxBackoff)
	}
	if st := c.Status(); st.Failures != 13 {
		t.Fatalf("%d attempts, want 13", st.Failures)
	}
	// Before the wait is up, nothing is tried.
	f.clock.Set(c.Status().NextTry.Add(-time.Second))
	tick(t, c, false)
	if st := c.Status(); st.Failures != 13 {
		t.Fatalf("%d attempts, want 13: it tried before the wait was up", st.Failures)
	}
}

// A checkpoint file-anchored while the store was down, just before Warden
// stopped, is offered again when Warden starts.
func TestRestartOffersTheLastCheckpointAgain(t *testing.T) {
	f := newFixture(t)
	c := f.checkpointer()
	f.fake.SetDown(true)
	f.append(4)
	tick(t, c, true)

	f.fake.SetDown(false)
	f.open()
	c2 := f.checkpointer()
	if st := c2.Status(); st.Pending != 4 || st.Anchored != 4 {
		t.Fatalf("restart did not pick up the unanchored checkpoint: %+v", st)
	}
	tick(t, c2, false)
	f.requireStored(4, f.anchorLines()[0])

	// Starting again once it is stored adds nothing.
	f.open()
	tick(t, f.checkpointer(), false)
	if n := f.fake.Puts(); n != 1 {
		t.Fatalf("%d versions stored, want 1", n)
	}
}

// A different checkpoint already under the same name means a fork or someone
// else writing to the store: reported, not retried, and never overwritten.
func TestAConflictingStoredCheckpointIsReported(t *testing.T) {
	f := newFixture(t)
	name := s3.ObjectName(prefix, chainID, 2)
	if _, err := f.client.PutLocked(context.Background(), name, []byte(`{"not":"this chain's checkpoint"}`),
		time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	c := f.checkpointer()
	f.append(2)
	tick(t, c, true)
	if !strings.Contains(f.out.String(), "WARNING: the anchor store already holds a different checkpoint at size 2") {
		t.Fatalf("output:\n%s", f.out.String())
	}
	if st := c.Status(); st.Pending != 0 {
		t.Fatal("a conflicting checkpoint is still being retried")
	}
	if n := len(f.fake.Versions(name)); n != 1 {
		t.Fatalf("%d versions under %s, want the original only", n, name)
	}
}

// Without a store, nothing is pending and nothing is reported.
func TestWithoutAStoreOnlyTheFileIsWritten(t *testing.T) {
	f := newFixture(t)
	c, err := anchoring.New(anchoring.Config{
		Store: f.st, Key: f.key, Kid: kid, ChainID: chainID, AnchorPath: filepath.Join(f.dir, "anchor.jsonl"),
		Policy: checkpoint.Policy{Every: 2, Interval: time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.append(1)
	tick(t, c, false)
	if st := c.Status(); st.Anchored != 0 {
		t.Fatalf("checkpointed %d receipts before the policy was due", st.Anchored)
	}
	f.append(1)
	tick(t, c, false)
	if st := c.Status(); st.Anchored != 2 || st.Pending != 0 {
		t.Fatalf("status %+v, want 2 anchored and nothing pending", st)
	}
	if f.fake.Puts() != 0 {
		t.Fatal("something reached the store")
	}
}
