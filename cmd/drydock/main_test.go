package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWritableTempDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	if err := writableTempDir(); err != nil {
		t.Fatalf("a writable directory was refused: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("the check left %d files behind", len(left))
	}
	t.Setenv("TMPDIR", filepath.Join(dir, "missing"))
	if err := writableTempDir(); err == nil || !strings.Contains(err.Error(), "tmpfs") {
		t.Errorf("a missing directory was accepted: %v", err)
	}
}
