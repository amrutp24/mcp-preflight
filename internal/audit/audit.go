package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"
)

// GenesisHash is the starting PrevHash for the first record in a fresh audit log.
const GenesisHash = "genesis"

// Entry is a single tamper-evident audit event written as one JSONL line.
type Entry struct {
	Seq       int64     `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	SessionID string    `json:"session_id"`
	Server    string    `json:"server"`
	Direction string    `json:"direction"` // request | response | notification
	Method    string    `json:"method"`
	Tool      string    `json:"tool,omitempty"`
	Action    string    `json:"action"` // allow | deny | redact | warn
	Rule      string    `json:"rule,omitempty"`
	Reason    string    `json:"reason,omitempty"`
	PrevHash  string    `json:"prev_hash"`
	Hash      string    `json:"hash"`
}

// Logger appends hash-chained audit entries to an io.Writer (typically a file).
type Logger struct {
	mu       sync.Mutex
	w        io.Writer
	closer   io.Closer
	seq      int64
	prevHash string
}

// NewFileLogger opens or creates a JSONL audit log file, resuming the hash chain if non-empty.
func NewFileLogger(path string) (*Logger, error) {
	if path == "" {
		return &Logger{w: io.Discard, prevHash: GenesisHash}, nil
	}

	prevHash := GenesisHash
	var seq int64

	// If file already exists and has entries, resume from the last hash so appends keep the chain valid.
	if existing, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(existing)
		sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" {
				continue
			}
			var e Entry
			if err := json.Unmarshal([]byte(line), &e); err == nil && e.Hash != "" {
				prevHash = e.Hash
				seq = e.Seq
			}
		}
		_ = existing.Close()
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log %s: %w", path, err)
	}
	return &Logger{
		w:        f,
		closer:   f,
		seq:      seq,
		prevHash: prevHash,
	}, nil
}

// NewWriterLogger writes hash-chained audit entries to an arbitrary io.Writer (useful for tests).
func NewWriterLogger(w io.Writer) *Logger {
	return &Logger{w: w, prevHash: GenesisHash}
}

// Record computes the hash chain link and appends the entry.
func (l *Logger) Record(e Entry) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	e.Seq = l.seq
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
	e.PrevHash = l.prevHash
	e.Hash = computeHash(e)
	l.prevHash = e.Hash

	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	_, err = l.w.Write(b)
	return err
}

// Close closes the underlying file handle if one was opened.
func (l *Logger) Close() error {
	if l == nil || l.closer == nil {
		return nil
	}
	return l.closer.Close()
}

// VerifyResult reports the cryptographic integrity of a JSONL audit log.
type VerifyResult struct {
	OK          bool   `json:"ok"`
	Entries     int    `json:"entries"`
	BrokenLine  int    `json:"broken_line,omitempty"`
	ErrorDetail string `json:"error_detail,omitempty"`
}

// VerifyFile checks every line in a JSONL audit log to confirm no tampering or deletion occurred.
func VerifyFile(path string) VerifyResult {
	f, err := os.Open(path)
	if err != nil {
		return VerifyResult{OK: false, ErrorDetail: err.Error()}
	}
	defer f.Close()
	return VerifyReader(f)
}

// VerifyReader validates a hash-chained JSONL stream from an io.Reader.
func VerifyReader(r io.Reader) VerifyResult {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	expectedPrev := GenesisHash
	lineNum := 0
	count := 0

	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return VerifyResult{
				OK:          false,
				Entries:     count,
				BrokenLine:  lineNum,
				ErrorDetail: fmt.Sprintf("invalid JSON on line %d: %v", lineNum, err),
			}
		}
		if e.PrevHash != expectedPrev {
			return VerifyResult{
				OK:          false,
				Entries:     count,
				BrokenLine:  lineNum,
				ErrorDetail: fmt.Sprintf("chain break on line %d (seq %d): expected prev_hash %s, got %s", lineNum, e.Seq, expectedPrev, e.PrevHash),
			}
		}
		wantHash := computeHash(e)
		if e.Hash != wantHash {
			return VerifyResult{
				OK:          false,
				Entries:     count,
				BrokenLine:  lineNum,
				ErrorDetail: fmt.Sprintf("tampered entry on line %d (seq %d): expected hash %s, got %s", lineNum, e.Seq, wantHash, e.Hash),
			}
		}
		expectedPrev = e.Hash
		count++
	}
	if err := sc.Err(); err != nil {
		return VerifyResult{OK: false, Entries: count, ErrorDetail: err.Error()}
	}
	return VerifyResult{OK: true, Entries: count}
}

func computeHash(e Entry) string {
	copyEntry := e
	copyEntry.Hash = ""
	payload, _ := json.Marshal(copyEntry)
	sum := sha256.Sum256(append([]byte(e.PrevHash+"|"), payload...))
	return "sha256:" + hex.EncodeToString(sum[:])
}
