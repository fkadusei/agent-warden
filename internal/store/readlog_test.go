package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadLogMatchesExportAndCannotWrite(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "receipts.db")
	s := open(t, path, newKey(t))
	for i := range 3 {
		if _, err := s.Append(ctx, dec(i)); err != nil {
			t.Fatal(err)
		}
	}
	var want bytes.Buffer
	if err := s.Export(ctx, &want); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLog(ctx, path); err != nil || !bytes.Equal(got, want.Bytes()) || len(got) == 0 {
		t.Fatalf("while open: %d bytes, %v; want %d", len(got), err, want.Len())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadLog(ctx, path); err != nil || !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("after close: %d bytes, %v", len(got), err)
	}
	missing := filepath.Join(t.TempDir(), "none.db")
	if _, err := ReadLog(ctx, missing); err == nil {
		t.Fatal("read a log that does not exist")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("reading created a file: %v", err)
	}
}
