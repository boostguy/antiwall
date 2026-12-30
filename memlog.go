package edgeway

import (
	"io"
	"strings"
	"sync"
)

const DefaultMaxLogLines = 500

// MemLog is a thread-safe in-memory ring buffer of log lines that implements
// io.Writer and optionally tees writes to an underlying sink (such as stderr).
type MemLog struct {
	mu      sync.Mutex
	max     int
	lines   []string
	partial string
	sink    io.Writer
}

// NewMemLog returns a memory log keeping at most maxLines lines. If maxLines
// is <= 0, buffering is disabled and writes only forward to sink (if non-nil).
func NewMemLog(maxLines int, sink io.Writer) *MemLog {
	return &MemLog{
		max:  maxLines,
		sink: sink,
	}
}

func (m *MemLog) Write(p []byte) (int, error) {
	if m.sink != nil {
		_, _ = m.sink.Write(p)
	}
	if m.max <= 0 {
		return len(p), nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	parts := strings.Split(m.partial+string(p), "\n")
	m.partial = parts[len(parts)-1]
	for _, line := range parts[:len(parts)-1] {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		m.lines = append(m.lines, line)
	}
	if len(m.lines) > m.max {
		m.lines = append([]string(nil), m.lines[len(m.lines)-m.max:]...)
	}
	return len(p), nil
}

// Lines returns a copy of the buffered log lines, oldest first.
func (m *MemLog) Lines() []string {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.lines...)
}

// String joins all buffered log lines with newlines.
func (m *MemLog) String() string {
	return strings.Join(m.Lines(), "\n")
}

// MaxLines returns the configured line cap.
func (m *MemLog) MaxLines() int {
	if m == nil {
		return 0
	}
	return m.max
}

// Clear empties all buffered log lines.
func (m *MemLog) Clear() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.lines = nil
	m.partial = ""
	m.mu.Unlock()
}
