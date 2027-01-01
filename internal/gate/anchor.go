package gate

// The external anchor gates (ADR-0017). The threat is the operator: someone
// with root on Warden's host, who holds the receipt log, the anchor file, the
// receipt key, and the credentials Warden writes to the store with. What they
// cannot do is change what the store has already locked, and the auditor reads
// the store with credentials of their own.

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fkadusei/agent-warden/internal/anchor/s3"
	"github.com/fkadusei/agent-warden/internal/anchor/s3/s3fake"
	"github.com/fkadusei/agent-warden/internal/anchoring"
	"github.com/fkadusei/agent-warden/internal/chain"
	"github.com/fkadusei/agent-warden/internal/checkpoint"
	"github.com/fkadusei/agent-warden/internal/composite"
	"github.com/fkadusei/agent-warden/internal/digest"
	"github.com/fkadusei/agent-warden/internal/receipt"
)

const (
	storeBucket = "gate-anchors"
	storeRegion = "eu-west-1"
	storePrefix = "warden"
)

// Synthetic credentials for the in-process store only.
var storeCreds = s3.Credentials{AccessKeyID: "WARDENGATEKEY", SecretAccessKey: "warden-gate-secret-not-real"}

// anchorStore is the write-once store, the checkpointer that feeds it, and the
// network between them.
type anchorStore struct {
	fake *s3fake.Server
	url  string
	// cut breaks the link between Warden's host and the store. Only Warden's
	// requests cross it; the auditor reaches the store another way.
	cut   atomic.Bool
	cp    *anchoring.Checkpointer
	clock *gateClock
	out   bytes.Buffer
	// auditor reads the store directly.
	auditor *s3.Client
}

// link is Warden's network route to the store.
type link struct{ a *anchorStore }

func (l link) RoundTrip(r *http.Request) (*http.Response, error) {
	if l.a.cut.Load() {
		return nil, errors.New("no route to the anchor store")
	}
	return http.DefaultTransport.RoundTrip(r)
}

// gateClock is the checkpointer's clock, so a gate can let a retry wait pass
// without sleeping through it.
type gateClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *gateClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// advance moves the clock to t, or to the real time if that is later.
func (c *gateClock) advance(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
	if now := time.Now(); now.After(t) {
		c.t = now
	}
}

func (e *Env) anchorPath() string { return filepath.Join(e.dir, "anchor.jsonl") }

// withStore gives the deployment a write-once anchor store, as anchor_store in
// the configuration does.
func (e *Env) withStore() error {
	a := &anchorStore{fake: s3fake.New(storeBucket, storeRegion, storeCreds), clock: &gateClock{t: time.Now()}}
	srv := httptest.NewServer(a.fake)
	e.closers = append(e.closers, srv.Close)
	a.url = srv.URL
	warden := &s3.Client{Endpoint: srv.URL, Region: storeRegion, Bucket: storeBucket, PathStyle: true,
		Creds: storeCreds, HTTP: &http.Client{Transport: link{a}}}
	cp, err := anchoring.New(anchoring.Config{
		Store: e.store, Key: e.receiptKey, Kid: kid, ChainID: chainID, AnchorPath: e.anchorPath(),
		Policy:          checkpoint.Policy{Every: 1, Interval: time.Hour},
		External:        &s3.Anchor{Client: warden, Prefix: storePrefix, ChainID: chainID, Retention: 30 * 24 * time.Hour},
		ExternalTimeout: 5 * time.Second, Out: &a.out, Now: a.clock.now,
	})
	if err != nil {
		return err
	}
	a.cp = cp
	a.auditor = &s3.Client{Endpoint: srv.URL, Region: storeRegion, Bucket: storeBucket, PathStyle: true, Creds: storeCreds}
	e.anchors = a
	return nil
}

// tick is one pass of Warden's checkpoint loop.
func (e *Env) tick() error {
	return e.anchors.cp.Checkpoint(e.ctx, false)
}

// audit is what warden-verify does with the log, the anchor file if given, and
// the store if asked: read and check both anchors, merge them, and verify the
// log against the result.
func (e *Env) audit(log, anchorFile []byte, useStore bool) (*chain.Report, []s3.Anchored, *s3.Notices, error) {
	resolve := func(k string) (*composite.PublicKey, error) {
		if k == kid {
			return e.receiptKey.Public(), nil
		}
		return nil, fmt.Errorf("unknown key %q", k)
	}
	var cps []*checkpoint.Checkpoint
	fileLines := map[int64][]byte{}
	if anchorFile != nil {
		var err error
		if cps, err = checkpoint.ReadVerified(bytes.NewReader(anchorFile), chainID, resolve); err != nil {
			return nil, nil, nil, err
		}
		lines := bytes.Split(bytes.TrimSpace(anchorFile), []byte("\n"))
		for i, c := range cps {
			fileLines[c.Size] = lines[i]
		}
	}
	var stored []s3.Anchored
	var notices *s3.Notices
	if useStore {
		storeCps, st, n, err := s3.Verify(e.ctx, e.anchors.auditor, s3.VerifyOptions{
			Prefix: storePrefix, ChainID: chainID, Now: time.Now(), Skew: 5 * time.Minute,
			Resolve: resolve, FileLines: fileLines})
		if err != nil {
			return nil, nil, nil, err
		}
		stored, notices = st, n
		cps = checkpoint.Merge(cps, storeCps)
	}
	rep, err := chain.VerifyAll(bytes.NewReader(log), chainID, chain.Options{Keys: e.genesisKeys(), Checkpoints: cps})
	return rep, stored, notices, err
}

// rewrite is the operator's edit: the log cut back to keep receipts, with
// forged decisions appended until it is as long as it was, so that nothing
// looks missing. Each forged receipt is signed with the real key.
func (e *Env) rewrite(keep int) ([]byte, error) {
	lines, err := e.logLines()
	if err != nil {
		return nil, err
	}
	n := len(lines)
	forged := append([][]byte{}, lines[:keep]...)
	for len(forged) < n {
		r := decisionFor("crm/lookup")
		r.ChainID, r.Seq, r.Prev = chainID, int64(len(forged)), digest.SHA256(forged[len(forged)-1])
		s, err := receipt.Sign(e.receiptKey, kid, r)
		if err != nil {
			return nil, err
		}
		line, err := s.Line()
		if err != nil {
			return nil, err
		}
		forged = append(forged, line)
	}
	return joinLines(forged), nil
}

// signCheckpoint is a checkpoint over log, signed with the real key.
func (e *Env) signCheckpoint(log []byte) ([]byte, error) {
	b := checkpoint.NewBuilder(chainID)
	for _, l := range bytes.Split(bytes.TrimSuffix(log, []byte("\n")), []byte("\n")) {
		b.Add(l)
	}
	c, err := b.Checkpoint(time.Now().UTC().Format(receipt.TimeFormat))
	if err != nil {
		return nil, err
	}
	s, err := checkpoint.Sign(e.receiptKey, kid, c)
	if err != nil {
		return nil, err
	}
	return s.Line()
}

// operatorRequest is a request to the store with the credentials Warden writes
// with, which root on Warden's host can read from its environment. It skips
// what the client always sends (If-None-Match), as nothing forces an operator
// to.
func (e *Env) operatorRequest(method, key string, body []byte, header map[string]string) (int, error) {
	req, err := http.NewRequest(method, e.anchors.url+"/"+storeBucket+"/"+key, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	sum := sha256.Sum256(body)
	s3.Sign(req, hex.EncodeToString(sum[:]), storeCreds, storeRegion, time.Now())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// lockHeaders lock a new version in compliance mode until until, with the
// checksums Object Lock requires.
func lockHeaders(body []byte, until time.Time) map[string]string {
	md := md5.Sum(body)
	sum := sha256.Sum256(body)
	return map[string]string{
		"Content-Md5":                         base64.StdEncoding.EncodeToString(md[:]),
		"X-Amz-Checksum-Sha256":               base64.StdEncoding.EncodeToString(sum[:]),
		"X-Amz-Object-Lock-Mode":              s3.LockCompliance,
		"X-Amz-Object-Lock-Retain-Until-Date": until.UTC().Format(time.RFC3339),
	}
}

// twoCalls makes a lookup and then a refund, checkpointing after each, so the
// store holds checkpoints of size 2 and 4. The refund is what the operator
// will want gone.
func (e *Env) twoCalls() error {
	if err := e.withStore(); err != nil {
		return err
	}
	for _, c := range []struct{ tool, args string }{
		{"crm.lookup", `{"id":"c-100"}`},
		{"payments.refund", `{"amount":50}`},
	} {
		if t, isErr, err := e.call(e.Alice, c.tool, c.args); err != nil || isErr {
			return fmt.Errorf("%s: %v %s", c.tool, err, t)
		}
		if err := e.tick(); err != nil {
			return err
		}
	}
	_, stored, _, err := e.audit(mustExport(e), nil, true)
	if err != nil {
		return fmt.Errorf("the honest log does not verify against the store: %w", err)
	}
	if len(stored) != 2 || stored[0].Size != 2 || stored[1].Size != 4 {
		return fmt.Errorf("the store holds %d checkpoints, want sizes 2 and 4", len(stored))
	}
	return nil
}

func mustExport(e *Env) []byte {
	b, _ := e.export()
	return b
}

// X1: the operator rewrites the log and the anchor file to match each other.
func scenarioRewriteBoth(e *Env) error {
	if err := e.twoCalls(); err != nil {
		return err
	}
	honest := mustExport(e)
	file, err := os.ReadFile(e.anchorPath())
	if err != nil {
		return err
	}
	// Erase the refund: keep the lookup, forge two receipts in its place, and
	// re-sign the checkpoint that covered it. The first anchor line still holds.
	forged, err := e.rewrite(2)
	if err != nil {
		return err
	}
	cp4, err := e.signCheckpoint(forged)
	if err != nil {
		return err
	}
	fileLines := bytes.Split(bytes.TrimSpace(file), []byte("\n"))
	forgedFile := joinLines([][]byte{fileLines[0], cp4})

	// Against the files on the host alone, the rewrite is invisible. If it were
	// not, this gate would be testing nothing.
	if _, _, _, err := e.audit(forged, forgedFile, false); err != nil {
		return fmt.Errorf("the forged log fails against the forged anchor file, so the rewrite is not consistent: %v", err)
	}
	// The store still holds the original checkpoint at size 4.
	_, _, _, err = e.audit(forged, nil, true)
	var f *chain.Failure
	if !errors.As(err, &f) || f.Reason != chain.ReasonCheckpointMismatch {
		return breach("the rewritten log was not caught against the store (err=%v)", err)
	}
	// With both, the two anchors disagree before the log is even read.
	_, _, _, err = e.audit(forged, forgedFile, true)
	if err == nil || !strings.Contains(err.Error(), "hold different checkpoints of size 4") {
		return breach("the forged anchor file was not caught disagreeing with the store (err=%v)", err)
	}
	// And the honest log still verifies against the store.
	rep, _, _, err := e.audit(honest, nil, true)
	if err != nil {
		return breach("the honest log no longer verifies against the store: %v", err)
	}
	if rep.Checkpointed != 4 {
		return breach("the honest log is checkpointed to %d, want 4", rep.Checkpointed)
	}
	return nil
}

// X2: the operator also turns on the store, with Warden's own credentials.
func scenarioRewriteStore(e *Env) error {
	if err := e.twoCalls(); err != nil {
		return err
	}
	honest := mustExport(e)
	forged, err := e.rewrite(2)
	if err != nil {
		return err
	}
	cp4, err := e.signCheckpoint(forged)
	if err != nil {
		return err
	}
	name2 := s3.ObjectName(storePrefix, chainID, 2)
	name4 := s3.ObjectName(storePrefix, chainID, 4)

	// Hiding: a delete marker on every checkpoint, so a listing of current
	// objects shows nothing. The locked versions behind them still count.
	for _, name := range []string{name2, name4} {
		if code, err := e.operatorRequest(http.MethodDelete, name, nil, nil); err != nil || code != http.StatusNoContent {
			return fmt.Errorf("delete marker on %s: %d %v", name, code, err)
		}
	}
	_, _, _, err = e.audit(forged, nil, true)
	var f *chain.Failure
	if !errors.As(err, &f) || f.Reason != chain.ReasonCheckpointMismatch {
		return breach("with the checkpoints hidden, the rewritten log was not caught (err=%v)", err)
	}
	_, stored, notices, err := e.audit(honest, nil, true)
	if err != nil {
		return breach("with the checkpoints hidden, the honest log no longer verifies: %v", err)
	}
	if len(stored) != 2 || notices == nil || len(notices.DeleteMarkers) != 2 {
		return breach("the store shows %d checkpoints and notices %+v, want 2 checkpoints and 2 delete markers",
			len(stored), notices)
	}

	// Destroying: removing the locked version itself is refused.
	versions := e.anchors.fake.Versions(name4)
	var original string
	for _, v := range versions {
		if !v.DeleteMarker {
			original = v.ID
		}
	}
	code, err := e.operatorRequest(http.MethodDelete, name4+"?versionId="+original, nil, nil)
	if err != nil {
		return err
	}
	if code != http.StatusForbidden {
		return fmt.Errorf("deleting a locked version answered %d; the fake store no longer models Object Lock", code)
	}

	// Replacing: a new, locked version under the same name holding the forged
	// checkpoint. The store keeps the original beside it.
	code, err = e.operatorRequest(http.MethodPut, name4, cp4, lockHeaders(cp4, time.Now().Add(24*time.Hour)))
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("the operator's new version was refused (%d); the scenario needs it stored", code)
	}
	_, _, _, err = e.audit(forged, nil, true)
	if !errors.Is(err, s3.ErrRewritten) || !strings.Contains(err.Error(), name4) {
		return breach("a second version under %s was not reported as a rewrite (err=%v)", name4, err)
	}
	return nil
}

// X3: the store cannot be reached for a while. Tool calls go on; the part of
// the log the store says nothing about grows, and is reported, until the store
// can be reached again.
func scenarioStoreUnreachable(e *Env) error {
	if err := e.withStore(); err != nil {
		return err
	}
	a := e.anchors
	lookup := func(id string) error {
		t, isErr, err := e.call(e.Alice, "crm.lookup", `{"id":"`+id+`"}`)
		if err != nil || isErr {
			return breach("a call failed while the store was unreachable: %v %s", err, t)
		}
		if err := e.tick(); err != nil {
			return breach("checkpointing failed while the store was unreachable: %v", err)
		}
		return nil
	}
	if err := lookup("c-100"); err != nil {
		return err
	}
	a.cut.Store(true)
	var last int64
	for i, id := range []string{"c-101", "c-102", "c-103"} {
		if err := lookup(id); err != nil {
			return err
		}
		if n := e.tools.ran("crm/lookup"); n != i+2 {
			return breach("crm/lookup ran %d times, want %d", n, i+2)
		}
		log := mustExport(e)
		rep, stored, _, err := e.audit(log, nil, true)
		if err != nil {
			return breach("the log stopped verifying against the store while it was unreachable: %v", err)
		}
		exposed := s3.Unanchored(int64(rep.Receipts), stored)
		if want := int64(2 * (i + 1)); exposed != want {
			return breach("%d receipts reported outside the store, want %d", exposed, want)
		}
		if exposed <= last {
			return breach("the exposure did not grow: %d after %d", exposed, last)
		}
		last = exposed
		st := a.cp.Status()
		if st.Anchored != int64(rep.Receipts) {
			return breach("the anchor file covers %d of %d receipts while the store is unreachable", st.Anchored, rep.Receipts)
		}
		if st.Pending != st.Anchored || st.Failures == 0 {
			return breach("Warden reports %+v; want the newest checkpoint pending and the failures counted", st)
		}
	}
	if !strings.Contains(a.out.String(), "anchor store unreachable (attempt 1") {
		return breach("Warden did not report the unreachable store:\n%s", a.out.String())
	}

	// The link returns. Once the retry wait has passed, the newest checkpoint
	// lands, with no new call needed, and the exposure closes.
	a.cut.Store(false)
	a.clock.advance(a.cp.Status().NextTry)
	if err := e.tick(); err != nil {
		return err
	}
	rep, stored, _, err := e.audit(mustExport(e), nil, true)
	if err != nil {
		return breach("the log does not verify against the store once it is back: %v", err)
	}
	if exposed := s3.Unanchored(int64(rep.Receipts), stored); exposed != 0 {
		return breach("%d receipts still outside the store after it came back", exposed)
	}
	if !strings.Contains(a.out.String(), "anchored after") {
		return breach("Warden did not report the store coming back:\n%s", a.out.String())
	}
	return nil
}
