package shell

import (
	"strings"
	"sync"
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

var sensitiveKeyPrefixes = []string{
	"password=",
	"passwd=",
	"pass=",
	"pwd=",
	"token=",
	"access_token=",
	"auth_token=",
	"refresh_token=",
	"api_key=",
	"apikey=",
	"secret=",
	"client_secret=",
	"private_key=",
	"psh_password=",
	"psh_jwt_secret=",
}

var sensitiveFlags = []string{
	"--password",
	"--passwd",
	"--pass",
	"--token",
	"--access-token",
	"--auth-token",
	"--secret",
	"--client-secret",
	"--api-key",
	"--apikey",
	"--private-key",
}

// IsSensitiveCommand reports whether a command should be excluded from command history
// to prevent leaking passwords, tokens, private keys, or injecting terminal control sequences.
func IsSensitiveCommand(raw string) bool {
	if raw == "" {
		return true
	}
	// Classic HISTCONTROL=ignorespace convention: leading whitespace skips history.
	if raw[0] == ' ' || raw[0] == '\t' {
		return true
	}
	// Reject NUL, ANSI/OSC escapes, newlines, and other C0/C1 control characters.
	for _, r := range raw {
		if (r < 0x20 && r != '\t') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}

	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return true
	}

	lower := strings.ToLower(trimmed)

	// Block PEM keys and auth headers.
	if strings.Contains(lower, "-----begin ") ||
		strings.Contains(lower, "authorization:") ||
		strings.Contains(lower, "bearer ") {
		return true
	}

	// Block credentials embedded in URLs (e.g. https://user:pass@host).
	if hasURLCredentials(trimmed) {
		return true
	}

	tokens := strings.Fields(lower)
	for _, tok := range tokens {
		unquoted := strings.Trim(tok, `"'`)

		// Block sshpass invocations.
		if unquoted == "sshpass" || strings.HasSuffix(unquoted, "/sshpass") {
			return true
		}

		// Block sensitive flags (--password, --token=..., etc.).
		for _, flag := range sensitiveFlags {
			if unquoted == flag || strings.HasPrefix(unquoted, flag+"=") {
				return true
			}
		}

		// Block sensitive key=value assignments (including export FOO_TOKEN=...).
		for _, prefix := range sensitiveKeyPrefixes {
			if strings.HasPrefix(unquoted, prefix) {
				return true
			}
		}
		if eqIdx := strings.IndexByte(unquoted, '='); eqIdx > 0 {
			key := unquoted[:eqIdx]
			if strings.Contains(key, "password") ||
				strings.Contains(key, "passwd") ||
				strings.Contains(key, "token") ||
				strings.Contains(key, "secret") ||
				strings.HasSuffix(key, "_api_key") ||
				strings.HasSuffix(key, "_apikey") ||
				strings.HasSuffix(key, "_private_key") {
				return true
			}
		}
	}

	return false
}

// hasURLCredentials detects scheme://user:pass@host patterns without matching ssh user@host:port.
func hasURLCredentials(s string) bool {
	for _, tok := range strings.Fields(s) {
		tok = strings.Trim(tok, `"'`)
		schemeIdx := strings.Index(tok, "://")
		if schemeIdx < 0 {
			continue
		}
		rest := tok[schemeIdx+3:]
		if slashIdx := strings.IndexByte(rest, '/'); slashIdx >= 0 {
			rest = rest[:slashIdx]
		}
		atIdx := strings.IndexByte(rest, '@')
		if atIdx <= 0 {
			continue
		}
		userinfo := rest[:atIdx]
		if strings.Contains(userinfo, ":") {
			return true
		}
	}
	return false
}
