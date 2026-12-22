package shell

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	log "github.com/fimreal/goutils/ezap"
)

const (
	defaultHistoryMaxSize = 500
	historyFileVersion    = 1
)

type historyFileData struct {
	Version int      `json:"version"`
	History []string `json:"history"`
}

// HistoryStore manages command history in memory with optional atomic disk persistence.
type HistoryStore struct {
	mu          sync.Mutex
	filePath    string
	maxSize     int
	entries     []string
	warnedWrite bool
}

// DefaultHistoryFile returns the default local cache path for psh command history.
func DefaultHistoryFile() string {
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		return filepath.Join(cacheDir, "psh", "history.json")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".psh", "history.json")
	}
	return ""
}

// NewHistoryStore creates a HistoryStore and loads any existing entries from filePath.
// An empty filePath keeps history in memory only without touching disk.
func NewHistoryStore(filePath string, maxSize int) *HistoryStore {
	if maxSize <= 0 {
		maxSize = defaultHistoryMaxSize
	}
	store := &HistoryStore{
		filePath: strings.TrimSpace(filePath),
		maxSize:  maxSize,
	}
	if store.filePath != "" {
		store.load()
	}
	return store
}

// FilePath returns the configured persistence file path (empty if in-memory only).
func (h *HistoryStore) FilePath() string {
	return h.filePath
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

// Add records a command if it is non-empty and passes sensitive-data filtering.
// Returns true if the command was added to history.
func (h *HistoryStore) Add(rawCmd string) bool {
	if IsSensitiveCommand(rawCmd) {
		return false
	}
	cmd := normalizeHistoryCommand(rawCmd)
	if cmd == "" {
		return false
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.appendDedupLocked(cmd)
	if h.filePath != "" {
		h.saveLocked()
	}
	return true
}

// Clear removes all history entries from memory and disk.
func (h *HistoryStore) Clear() error {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.entries = nil
	if h.filePath != "" {
		return h.saveLocked()
	}
	return nil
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

func (h *HistoryStore) load() {
	data, err := os.ReadFile(h.filePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Warnw("Failed to read history cache", "path", h.filePath, "error", err)
		}
		return
	}

	var rawEntries []string
	var fileData historyFileData
	if err := json.Unmarshal(data, &fileData); err == nil && (fileData.Version > 0 || fileData.History != nil) {
		rawEntries = fileData.History
	} else {
		// Fallback: accept plain newline-delimited history files.
		for _, line := range strings.Split(string(data), "\n") {
			rawEntries = append(rawEntries, line)
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	for _, raw := range rawEntries {
		if IsSensitiveCommand(raw) {
			continue
		}
		cmd := normalizeHistoryCommand(raw)
		if cmd == "" {
			continue
		}
		h.appendDedupLocked(cmd)
	}
}

func (h *HistoryStore) saveLocked() error {
	dir := filepath.Dir(h.filePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		h.warnWriteOnce(err)
		return err
	}

	payload, err := json.MarshalIndent(historyFileData{
		Version: historyFileVersion,
		History: h.entries,
	}, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	tmp, err := os.CreateTemp(dir, ".history-*.tmp")
	if err != nil {
		h.warnWriteOnce(err)
		return err
	}
	tmpPath := tmp.Name()

	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}

	if err := tmp.Chmod(0600); err != nil {
		cleanup()
		h.warnWriteOnce(err)
		return err
	}
	if _, err := tmp.Write(payload); err != nil {
		cleanup()
		h.warnWriteOnce(err)
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		h.warnWriteOnce(err)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		h.warnWriteOnce(err)
		return err
	}
	if err := os.Rename(tmpPath, h.filePath); err != nil {
		_ = os.Remove(tmpPath)
		h.warnWriteOnce(err)
		return err
	}
	return nil
}

func (h *HistoryStore) warnWriteOnce(err error) {
	if !h.warnedWrite {
		h.warnedWrite = true
		log.Warnw("Failed to persist history cache; continuing in memory", "path", h.filePath, "error", err)
	}
}

func normalizeHistoryCommand(raw string) string {
	cleaned := strings.ReplaceAll(raw, "\r", " ")
	cleaned = strings.ReplaceAll(cleaned, "\n", " ")
	return strings.TrimSpace(cleaned)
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
// and local disk cache to prevent leaking passwords, tokens, or private keys.
func IsSensitiveCommand(raw string) bool {
	if raw == "" {
		return true
	}
	// Classic HISTCONTROL=ignorespace convention: leading whitespace skips history.
	if raw[0] == ' ' || raw[0] == '\t' {
		return true
	}
	if strings.ContainsRune(raw, '\x00') {
		return true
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
