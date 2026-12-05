// Package audit is the gate's append-only, hash-chained log: every decision, who asked, which levels, which rule.
// Each line carries the SHA-256 of the previous line, so removing or editing a line breaks the chain (Verify).
// The log records ids, levels and rules, not content.
package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type Log struct {
	mu   sync.Mutex
	f    *os.File
	prev string
}

type Entry map[string]any

// Open appends to path (created 0600), continuing the chain from the last line.
func Open(path string) (*Log, error) {
	prev := ""
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<24)
		for sc.Scan() {
			prev = hash(sc.Bytes())
		}
		f.Close()
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f, prev: prev}, nil
}

func hash(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Write appends an entry; a failure to log is returned so the caller can refuse the action.
func (l *Log) Write(e Entry) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e["ts"] = time.Now().UTC().Format(time.RFC3339Nano)
	e["prev"] = l.prev
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(b, '\n')); err != nil {
		return err
	}
	l.prev = hash(b)
	return l.f.Sync()
}

func (l *Log) Close() error { return l.f.Close() }

// Verify checks the chain of a log file and returns the number of entries.
func Verify(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	prev, n := "", 0
	for sc.Scan() {
		n++
		var e struct {
			Prev string `json:"prev"`
		}
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return n, fmt.Errorf("line %d: %w", n, err)
		}
		if e.Prev != prev {
			return n, fmt.Errorf("line %d: chain broken", n)
		}
		prev = hash(sc.Bytes())
	}
	return n, sc.Err()
}
