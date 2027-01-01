package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fkadusei/agent-warden/internal/broker"
	"github.com/fkadusei/agent-warden/internal/receipt"
)

// approvedRefund proposes a refund that needs approval and approves it.
func approvedRefund(t *testing.T, f *fixture) int64 {
	t.Helper()
	ctx := context.Background()
	resp, err := f.gw.Call(ctx, f.aliceCred, "payments", "refund", json.RawMessage(`{"amount":500}`))
	if err != nil || resp.Status != StatusPending {
		t.Fatalf("call: %+v, %v", resp, err)
	}
	if _, err := f.gw.Approve(ctx, f.statement(t, f.bob, "bob@tenant-a", resp.DecisionSeq, receipt.Approved, 10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	return resp.DecisionSeq
}

// An approval is for one run. If the tool ran and its result could not be
// receipted, asking again must not run it a second time (W6).
func TestAnApprovalIsSpentEvenIfTheResultIsNotRecorded(t *testing.T) {
	f := newFixture(t)
	seq := approvedRefund(t, f)
	f.up.tools["payments/refund"].handler = func(json.RawMessage, []broker.Credential) (*ToolResult, error) {
		f.st.Close()
		return &ToolResult{Content: []byte("done")}, nil
	}
	if _, err := f.gw.Resume(context.Background(), f.aliceCred, seq); !errors.Is(err, ErrReceipt) {
		t.Fatalf("resume: %v, want ErrReceipt", err)
	}
	if _, err := f.gw.Resume(context.Background(), f.aliceCred, seq); !errors.Is(err, ErrNotPending) {
		t.Fatalf("second resume: %v, want ErrNotPending", err)
	}
	if got := f.up.called(); len(got) != 1 {
		t.Fatalf("the tool ran %d times", len(got))
	}
}

// An agent that disconnects while the tool runs must not leave the action without a
// result receipt.
func TestADisconnectStillRecordsTheResult(t *testing.T) {
	f := newFixture(t)
	seq := approvedRefund(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	f.up.tools["payments/refund"].handler = func(json.RawMessage, []broker.Credential) (*ToolResult, error) {
		cancel()
		return &ToolResult{Content: []byte("done")}, nil
	}
	resp, err := f.gw.Resume(ctx, f.aliceCred, seq)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if r := f.receipt(t, resp.ResultSeq); r.Result == nil || r.Result.Status != receipt.StatusOK || r.Result.DecisionSeq != seq {
		t.Fatalf("result receipt %+v", r)
	}
	f.verifyLog(t)
}
