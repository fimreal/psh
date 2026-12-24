package shell

import (
	"strings"
	"sync"

	"github.com/fimreal/psh/internal/audit"
)

const (
	defaultHistoryMaxSize = 500
	maxHistoryEntryLen    = 4096
)

// HistoryStore manages per-session local shell command history strictly in memory.
// It never persists commands to server disk and is never shared across sessions.
type HistoryStore struct {
	mu      sync.Mutex
	maxSize int
	entries []string
}

// NewHistoryStore creates an empty in-memory HistoryStore bounded to maxSize entries.
func NewHistoryStore(maxSize int) *HistoryStore {
	if maxSize <= 0 {
		maxSize = defaultHistoryMaxSize
	}
	return &HistoryStore{
		maxSize: maxSize,
	}
}

// MaxSize returns the maximum number of entries retained by this store.
func (h *HistoryStore) MaxSize() int {
	return h.maxSize
}

// Snapshot returns a copy of all stored history entries in chronological order (oldest first).
func (h *HistoryStore) Snapshot() []string {
	h.mu.Lock()
	defer h.mu.Unlock()

	if len(h.entries) == 0 {
		return nil
	}
	cp := make([]string, len(h.entries))
	copy(cp, h.entries)
	return cp
}

// Len returns the number of entries currently stored.
func (h *HistoryStore) Len() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.entries)
}

// Add records a command if it is non-empty, within length limits, and passes sensitive-data filtering.
// Returns the normalized command and true if added.
func (h *HistoryStore) Add(rawCmd string) (string, bool) {
	if len(rawCmd) > maxHistoryEntryLen || IsSensitiveCommand(rawCmd) {
		return "", false
	}
	cmd := normalizeHistoryCommand(rawCmd)
	if cmd == "" {
		return "", false
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.appendDedupLocked(cmd)
	return cmd, true
}

// Prepend imports client-provided history entries ahead of any entries already recorded
// in this session, filtering sensitive or malformed entries and enforcing maxSize.
// Returns the number of accepted entries.
func (h *HistoryStore) Prepend(entries []string) int {
	if len(entries) == 0 {
		return 0
	}

	valid := make([]string, 0, min(len(entries), h.maxSize))
	for _, raw := range entries {
		if len(raw) > maxHistoryEntryLen || IsSensitiveCommand(raw) {
			continue
		}
		cmd := normalizeHistoryCommand(raw)
		if cmd == "" {
			continue
		}
		valid = append(valid, cmd)
	}
	if len(valid) == 0 {
		return 0
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	existing := h.entries
	h.entries = nil
	for _, cmd := range valid {
		h.appendDedupLocked(cmd)
	}
	for _, cmd := range existing {
		h.appendDedupLocked(cmd)
	}
	return len(valid)
}

// Clear removes all history entries from memory.
func (h *HistoryStore) Clear() {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.entries = nil
}

func (h *HistoryStore) appendDedupLocked(cmd string) {
	// Remove any previous identical command so the latest usage sits at the end.
	filtered := h.entries[:0]
	for _, existing := range h.entries {
		if existing != cmd {
			filtered = append(filtered, existing)
		}
	}
	h.entries = append(filtered, cmd)
	if len(h.entries) > h.maxSize {
		excess := len(h.entries) - h.maxSize
		trimmed := make([]string, h.maxSize)
		copy(trimmed, h.entries[excess:])
		h.entries = trimmed
	}
}

func normalizeHistoryCommand(raw string) string {
	return strings.TrimSpace(raw)
}

// IsSensitiveCommand delegates to audit.IsSensitiveCommand so command history
// and audit logging enforce the exact same sensitive-command policy.
func IsSensitiveCommand(raw string) bool {
	return audit.IsSensitiveCommand(raw)
}
