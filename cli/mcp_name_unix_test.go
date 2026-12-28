//go:build !windows

package main

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadJSONCSkipsAPipe(t *testing.T) {
	pipe := filepath.Join(t.TempDir(), ".mcp.json")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan bool, 1)
	go func() { done <- readJSONC(pipe, &struct{}{}) }()
	select {
	case ok := <-done:
		if ok {
			t.Fatal("read a pipe")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("blocked on a pipe")
	}
}
