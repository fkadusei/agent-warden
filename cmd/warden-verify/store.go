package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/fkadusei/agent-warden/internal/anchor/s3"
	"github.com/fkadusei/agent-warden/internal/checkpoint"
	"github.com/fkadusei/agent-warden/internal/composite"
	"github.com/fkadusei/agent-warden/internal/config"
)

// storeFlags name the write-once object store to read checkpoints from
// (ADR-0017). The verifier reads it itself, with read-only credentials of its
// own, rather than trusting a copy handed over by the operator.
type storeFlags struct {
	endpoint, region, bucket, prefix *string
	pathStyle                        *bool
	skew, timeout                    *time.Duration
}

func addStoreFlags(fs *flag.FlagSet) storeFlags {
	return storeFlags{
		endpoint: fs.String("store-endpoint", "", "anchor store base URL, such as https://s3.eu-west-1.amazonaws.com; "+
			"read-only credentials from "+config.EnvAnchorAccessKeyID+" and "+config.EnvAnchorSecretAccessKey),
		region:    fs.String("store-region", "", "anchor store region"),
		bucket:    fs.String("store-bucket", "", "anchor store bucket"),
		prefix:    fs.String("store-prefix", "", "prefix before <chain_id>/ in the store's object names"),
		pathStyle: fs.Bool("store-path-style", false, "put the bucket in the URL path (most local stores)"),
		skew: fs.Duration("store-skew", 5*time.Minute,
			"how much later than the store's own time a checkpoint may say it was made"),
		timeout: fs.Duration("store-timeout", 30*time.Second, "timeout for each request to the store"),
	}
}

func (f storeFlags) set() bool {
	return *f.endpoint != "" || *f.region != "" || *f.bucket != "" || *f.prefix != ""
}

// location is how the report names the store.
func (f storeFlags) location(chainID string) string {
	return fmt.Sprintf("%s, bucket %s, %s", *f.endpoint, *f.bucket, s3.ChainPrefix(*f.prefix, chainID))
}

// client checks the flags and builds a client. Errors are usage errors.
func (f storeFlags) client() (*s3.Client, error) {
	if *f.endpoint == "" || *f.region == "" || *f.bucket == "" {
		return nil, errors.New("--store-endpoint, --store-region and --store-bucket go together")
	}
	if err := config.CheckStoreEndpoint(*f.endpoint); err != nil {
		return nil, fmt.Errorf("--store-endpoint: %w", err)
	}
	if *f.skew < 0 || *f.timeout < time.Second {
		return nil, errors.New("--store-skew must not be negative and --store-timeout must be at least 1s")
	}
	creds := s3.Credentials{AccessKeyID: os.Getenv(config.EnvAnchorAccessKeyID),
		SecretAccessKey: os.Getenv(config.EnvAnchorSecretAccessKey)}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return nil, fmt.Errorf("the anchor store needs %s and %s", config.EnvAnchorAccessKeyID, config.EnvAnchorSecretAccessKey)
	}
	return &s3.Client{Endpoint: *f.endpoint, Region: *f.region, Bucket: *f.bucket, PathStyle: *f.pathStyle,
		Creds: creds, HTTP: &http.Client{Timeout: *f.timeout}}, nil
}

// storeView is what the report says about the store.
type storeView struct {
	Location    string        `json:"location"`
	Checkpoints []s3.Anchored `json:"checkpoints"`
	Notices     *s3.Notices   `json:"notices,omitempty"`
	// Unanchored is how many receipts come after the store's newest checkpoint:
	// the part of the log the store says nothing about.
	Unanchored int64 `json:"unanchored"`
}

// readStore reads and checks the store's checkpoints for chainID with
// s3.Verify, which applies ADR-0017's rules and checks each line against its
// name, the store's time and the anchor file.
func readStore(f storeFlags, client *s3.Client, chainID string, resolve func(string) (*composite.PublicKey, error),
	fileLines map[int64][]byte) ([]*checkpoint.Checkpoint, *storeView, error) {
	cps, stored, notices, err := s3.Verify(context.Background(), client, s3.VerifyOptions{
		Prefix: *f.prefix, ChainID: chainID, Now: time.Now(), Skew: *f.skew, Resolve: resolve, FileLines: fileLines})
	if err != nil {
		return nil, nil, err
	}
	return cps, &storeView{Location: f.location(chainID), Checkpoints: stored, Notices: notices}, nil
}
