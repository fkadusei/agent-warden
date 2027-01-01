package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fkadusei/agent-warden/internal/anchor/s3"
	"github.com/fkadusei/agent-warden/internal/anchoring"
	"github.com/fkadusei/agent-warden/internal/approverapi"
	"github.com/fkadusei/agent-warden/internal/checkpoint"
	"github.com/fkadusei/agent-warden/internal/composite"
	"github.com/fkadusei/agent-warden/internal/config"
	"github.com/fkadusei/agent-warden/internal/gateway"
	"github.com/fkadusei/agent-warden/internal/identity"
	"github.com/fkadusei/agent-warden/internal/inspect"
	"github.com/fkadusei/agent-warden/internal/keyfile"
	"github.com/fkadusei/agent-warden/internal/keys"
	"github.com/fkadusei/agent-warden/internal/mcpgw"
	"github.com/fkadusei/agent-warden/internal/policy"
	"github.com/fkadusei/agent-warden/internal/registry"
	"github.com/fkadusei/agent-warden/internal/store"
	"github.com/fkadusei/agent-warden/internal/tsa"
	"github.com/fkadusei/agent-warden/internal/upstream"
)

func cmdServe(ctx context.Context, args []string, _ io.Reader, out io.Writer) error {
	fs := flags("serve", out)
	cfgPath := configFlag(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	return serve(ctx, cfg, out, nil)
}

type addrs struct{ Agent, Approver string }

// serve runs until ctx is done. ready, if set, is called once both listeners are up.
func serve(ctx context.Context, cfg *config.Config, out io.Writer, ready func(addrs)) error {
	out = &lockedWriter{w: out} // checkpoints and reconnects report from other goroutines
	caDER, err := keyfile.ReadCertificate(cfg.Path(cfg.TLS.CACert))
	if err != nil {
		return err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	serverKey, err := keyfile.ReadMLDSA(cfg.Path(cfg.TLS.ServerKey))
	if err != nil {
		return err
	}
	serverDER, err := keyfile.ReadCertificate(cfg.Path(cfg.TLS.ServerCert))
	if err != nil {
		return err
	}
	serverCert := tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}

	receiptKey, err := keyfile.ReadComposite(cfg.Path(cfg.ReceiptKey))
	if err != nil {
		return err
	}
	if cfg.ReceiptCert != "" {
		der, err := keyfile.ReadCertificate(cfg.Path(cfg.ReceiptCert))
		if err != nil {
			return err
		}
		ep, err := identity.VerifyKeyEpoch(der, pool, time.Now())
		if err != nil {
			return fmt.Errorf("receipt certificate: %w", err)
		}
		if ep.Kid != cfg.Kid || !bytes.Equal(ep.Key.Bytes(), receiptKey.Public().Bytes()) {
			return errors.New("receipt certificate does not match the configured kid and receipt key")
		}
	}

	st, err := store.Open(cfg.Path(cfg.Store), receiptKey, cfg.Kid, cfg.ChainID)
	if err != nil {
		return err
	}
	defer st.Close()

	policyText, err := os.ReadFile(cfg.Path(cfg.Policy))
	if err != nil {
		return err
	}
	eng, err := policy.Load(cfg.Policy, policyText)
	if err != nil {
		return err
	}
	pins, err := os.ReadFile(cfg.Path(cfg.Pins))
	if err != nil {
		return fmt.Errorf("%w (run `warden pin --write` after reviewing the tools)", err)
	}
	reg, err := registry.Load(pins)
	if err != nil {
		return err
	}
	brk, err := loadBroker(cfg)
	if err != nil {
		return err
	}
	approvers, err := loadApprovers(cfg.Path(cfg.Approvers))
	if err != nil {
		return err
	}

	servers, names := upstreamServers(cfg)
	up, err := upstream.Connect(ctx, servers, brk, nil)
	if err != nil {
		return err
	}
	defer up.Close()

	// The inspector looks for directives naming the exposed tools, which are known
	// only once the handler is built; it is set before anything is served.
	var toolNames []string
	gw, err := gateway.New(gateway.Config{
		Store: st, Registry: reg, Policy: eng, Broker: brk, Roots: pool, Approvers: approvers, Upstream: up,
		Roles:   func(p string) []string { return cfg.Roles[p] },
		Taint:   func(server, tool string) string { return cfg.Label(server, tool) },
		Inspect: func(content string) []string { return inspect.Flags(inspect.Inspect(content, toolNames)) },
	})
	if err != nil {
		return err
	}
	handler, exposed, err := mcpgw.NewHandler(ctx, gw, reg, up, names)
	if err != nil {
		return err
	}
	toolNames = exposed.Tools
	up.OnReconnect(func(server string, err error) {
		if err != nil {
			fmt.Fprintf(out, "Tool server %s stopped and could not be reached again: %v\n", server, err)
			return
		}
		fmt.Fprintf(out, "Tool server %s stopped; connected to it again\n", server)
		go reportChanges(ctx, out, up, reg, server, exposed.Tools)
	})

	agentLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	approverLn, err := net.Listen("tcp", cfg.ApproverListen)
	if err != nil {
		agentLn.Close()
		return err
	}
	agentSrv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, TLSConfig: &tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13,
	}}
	approverSrv := &http.Server{Handler: approverapi.NewServer(gw, st, approvers, nil).Handler(), ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS13}}

	errc := make(chan error, 2)
	go func() { errc <- agentSrv.ServeTLS(agentLn, "", "") }()
	go func() { errc <- approverSrv.ServeTLS(approverLn, "", "") }()

	cp, err := newCheckpointer(st, receiptKey, cfg, out)
	if err != nil {
		agentSrv.Close()
		approverSrv.Close()
		return err
	}
	cpCtx, stopCP := context.WithCancel(ctx)
	var cpDone sync.WaitGroup
	cpDone.Add(1)
	go func() { defer cpDone.Done(); cp.Run(cpCtx) }()

	fmt.Fprintf(out, "Warden serving chain %s\n  agents (MCP, mutual TLS): https://%s\n  approvers:                https://%s\n",
		cfg.ChainID, agentLn.Addr(), approverLn.Addr())
	fmt.Fprintf(out, "  tools exposed: %v\n", exposed.Tools)
	if cfg.TSA != nil {
		fmt.Fprintf(out, "  timestamps:               %s\n", cfg.TSA.URL)
	}
	if a := cfg.AnchorStore; a != nil {
		fmt.Fprintf(out, "  anchor store:             %s, bucket %s, prefix %s (locked %d days)\n",
			a.Endpoint, a.Bucket, s3.ChainPrefix(a.Prefix, cfg.ChainID), a.RetentionDays)
	}
	for id, reason := range exposed.Withheld {
		fmt.Fprintf(out, "  withheld %s: %s\n", id, reason)
	}
	if ready != nil {
		ready(addrs{Agent: agentLn.Addr().String(), Approver: approverLn.Addr().String()})
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errc:
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	agentSrv.Shutdown(shutdownCtx)
	approverSrv.Shutdown(shutdownCtx)
	stopCP()
	cpDone.Wait()
	if err := cp.Checkpoint(context.Background(), true); err != nil {
		fmt.Fprintf(out, "final checkpoint failed: %v\n", err)
	}
	fmt.Fprintln(out, "Warden stopped.")
	if errors.Is(serveErr, http.ErrServerClosed) {
		return nil
	}
	return serveErr
}

func loadApprovers(path string) (func(string) (*composite.PublicKey, error), error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return func(kid string) (*composite.PublicKey, error) {
			return nil, fmt.Errorf("no approvers are configured")
		}, nil
	}
	if err != nil {
		return nil, err
	}
	trusted, err := keys.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return keys.Resolver(trusted), nil
}

// newStoreAnchor builds the object store anchor, reading its access key from
// the environment.
func newStoreAnchor(cfg *config.Config) (*s3.Anchor, error) {
	a := cfg.AnchorStore
	if err := s3.ValidName(a.Prefix, cfg.ChainID); err != nil {
		return nil, fmt.Errorf("anchor_store: %w", err)
	}
	creds := s3.Credentials{AccessKeyID: os.Getenv(config.EnvAnchorAccessKeyID),
		SecretAccessKey: os.Getenv(config.EnvAnchorSecretAccessKey)}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return nil, fmt.Errorf("anchor_store: set %s and %s", config.EnvAnchorAccessKeyID, config.EnvAnchorSecretAccessKey)
	}
	client := &s3.Client{Endpoint: a.Endpoint, Region: a.Region, Bucket: a.Bucket, PathStyle: a.PathStyle,
		Creds: creds, HTTP: &http.Client{Timeout: a.Timeout.Duration}}
	return &s3.Anchor{Client: client, Prefix: a.Prefix, ChainID: cfg.ChainID,
		Retention: time.Duration(a.RetentionDays) * 24 * time.Hour}, nil
}

// newCheckpointer builds the checkpointer cfg describes.
func newCheckpointer(st *store.Store, key composite.Signer, cfg *config.Config, out io.Writer) (*anchoring.Checkpointer, error) {
	ac := anchoring.Config{
		Store: st, Key: key, Kid: cfg.Kid, ChainID: cfg.ChainID, AnchorPath: cfg.Path(cfg.Anchor),
		Policy: checkpoint.Policy{Every: cfg.CheckpointEvery, Interval: cfg.CheckpointInterval.Duration},
		Out:    out,
	}
	if cfg.TSA != nil {
		ac.Stamp = &tsa.Client{URL: cfg.TSA.URL, HTTP: &http.Client{Timeout: cfg.TSA.Timeout.Duration}}
		ac.Tokens = cfg.Path(cfg.TSA.Tokens)
	}
	if cfg.AnchorStore != nil {
		a, err := newStoreAnchor(cfg)
		if err != nil {
			return nil, err
		}
		ac.External, ac.ExternalTimeout = a, cfg.AnchorStore.Timeout.Duration
	}
	// A rotated chain's older checkpoints were signed by the keys it used then,
	// so the anchor is read with every key the chain has used (ADR-0016). A
	// missing trust file is not fatal: the current key alone is what an
	// unrotated chain needs.
	trusted, _ := trustedKeys(cfg)
	ac.Resolve = func(kid string) (*composite.PublicKey, error) {
		if kid == cfg.Kid {
			return key.Public(), nil
		}
		if pub, ok := trusted[kid]; ok {
			return pub, nil
		}
		return nil, fmt.Errorf("unknown key %q", kid)
	}
	return anchoring.New(ac)
}

// lockedWriter lets several goroutines write whole messages to w.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// reportChanges tells the operator which exposed tools a server no longer offers as they
// were reviewed. It only reports: the gateway checks the pin before every call.
func reportChanges(ctx context.Context, out io.Writer, up *upstream.Upstream, reg *registry.Registry, server string, exposed []string) {
	ms, err := up.Tools(ctx, server)
	if err != nil {
		return // reported when the next attempt to connect is made
	}
	offered := map[string]bool{}
	for _, m := range ms {
		name := server + "." + m.Name
		offered[name] = true
		if _, err := reg.Check(m); err != nil && slices.Contains(exposed, name) {
			fmt.Fprintf(out, "  %s changed since it was reviewed; calls to it are refused. Review it with `warden pin --details`, pin it, and restart Warden\n", printable(m.ID()))
		}
	}
	for _, name := range exposed {
		if strings.HasPrefix(name, server+".") && !offered[name] {
			fmt.Fprintf(out, "  %s is no longer offered\n", name)
		}
	}
}
