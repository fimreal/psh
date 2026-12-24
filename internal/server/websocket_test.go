package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fimreal/psh/internal/audit"
	"github.com/fimreal/psh/internal/auth"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

type wsCapture struct {
	output        string
	historyAdded  []string
	historyClears int
}

func readWSUntil(t *testing.T, conn *websocket.Conn, substr string, timeout time.Duration) wsCapture {
	t.Helper()
	var acc strings.Builder
	var cap wsCapture
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage error waiting for %q (got %q): %v", substr, acc.String(), err)
		}
		var resp WSResponse
		if err := json.Unmarshal(raw, &resp); err == nil {
			switch resp.Type {
			case "output":
				decoded, err := decodeBase64(resp.Data)
				if err == nil {
					acc.Write(decoded)
				}
			case "history_add":
				cap.historyAdded = append(cap.historyAdded, resp.Command)
			case "history_clear":
				cap.historyClears++
			default:
				acc.Write(raw)
			}
		} else {
			acc.Write(raw)
		}
		if strings.Contains(acc.String(), substr) {
			cap.output = acc.String()
			return cap
		}
	}
	t.Fatalf("timed out waiting for %q; accumulated output: %q", substr, acc.String())
	return cap
}

func sendWSInput(t *testing.T, conn *websocket.Conn, data string) {
	t.Helper()
	msg := WSMessage{
		Type: "input",
		Data: encodeBase64([]byte(data)),
	}
	if err := conn.WriteJSON(msg); err != nil {
		t.Fatalf("WriteJSON(%q) failed: %v", data, err)
	}
}

func sendWSHistorySync(t *testing.T, conn *websocket.Conn, entries []string) {
	t.Helper()
	msg := WSMessage{
		Type:    "history_sync",
		History: entries,
	}
	if err := conn.WriteJSON(msg); err != nil {
		t.Fatalf("WriteJSON(history_sync) failed: %v", err)
	}
}

func assertNoServerHistoryFile(t *testing.T, rootDir string) {
	t.Helper()
	err := filepath.WalkDir(rootDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.Contains(strings.ToLower(d.Name()), "history") {
			t.Fatalf("unexpected server-side history file created: %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", rootDir, err)
	}
}

func TestWebSocketHistoryClientIsolationAndNoServerPersistence(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tmpDir := t.TempDir()
	t.Setenv("HOME", tmpDir)
	t.Setenv("XDG_CACHE_HOME", filepath.Join(tmpDir, "cache"))
	auditPath := filepath.Join(tmpDir, "audit.jsonl")

	auditLogger, err := audit.NewLogger(auditPath, audit.LevelCommandFull)
	if err != nil {
		t.Fatalf("NewLogger failed: %v", err)
	}
	defer func() { _ = auditLogger.Close() }()

	authSvc := auth.NewService("test-secret", 3600, []string{"pass"})
	defer authSvc.Close()
	limiter := auth.NewLoginLimiter(5, 15)
	defer limiter.Close()
	sessMgr := auth.NewSessionManager(10)

	handler := NewHandler(authSvc, auditLogger, 3600, limiter, sessMgr, []string{"127.0.0.0/8"}, false, false, true, 100)
	SetupWebSocketOrigins([]string{"*"})

	r := gin.New()
	r.GET("/ws/terminal", handler.TerminalWSHandler)

	ts := httptest.NewServer(r)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/terminal"

	// Browser A (Session 1): runs a normal command and a sensitive command.
	connA1, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws A1 failed: %v", err)
	}
	readWSUntil(t, connA1, "$ ", 2*time.Second)

	sendWSInput(t, connA1, "help\r")
	capA1 := readWSUntil(t, connA1, "Available Commands:", 2*time.Second)
	if !reflect.DeepEqual(capA1.historyAdded, []string{"help"}) {
		t.Fatalf("Browser A1 history_add = %v, want [help]", capA1.historyAdded)
	}

	// Up arrow recalls "help", Ctrl+W deletes it, Ctrl+Y restores it.
	sendWSInput(t, connA1, "\x1b[A")
	readWSUntil(t, connA1, "$ help", 2*time.Second)
	sendWSInput(t, connA1, "\x17\x19")
	readWSUntil(t, connA1, "$ help", 2*time.Second)

	// Sensitive commands must NOT emit history_add, enter history, or leak into command-full audit logs.
	sensitiveInputs := []struct {
		cmd       string
		forbidden string
	}{
		{"PSH_PASSWORD=supersecret", "supersecret"},
		{"export API_TOKEN=tok_audit_999", "tok_audit_999"},
		{"curl https://admin:url_s3cr3t@example.com/repo.git", "url_s3cr3t"},
		{"cmd --password flag_secret host", "flag_secret"},
		{" hidden_leading_space_secret", "hidden_leading_space_secret"},
	}
	for _, tc := range sensitiveInputs {
		sendWSInput(t, connA1, "\x03"+tc.cmd+"\r")
		capSensitive := readWSUntil(t, connA1, "Unknown command:", 2*time.Second)
		if len(capSensitive.historyAdded) != 0 {
			t.Fatalf("sensitive command %q emitted history_add: %v", tc.cmd, capSensitive.historyAdded)
		}
	}

	// Newline + ANSI payload sent over WS must never break JSONL framing or inject ESC into audit logs.
	sendWSInput(t, connA1, "\x03help\x1b]0;ansi_title\x07\n")
	readWSUntil(t, connA1, "Available Commands:", 2*time.Second)

	sendWSInput(t, connA1, "\x04")
	readWSUntil(t, connA1, "Goodbye!", 2*time.Second)
	_ = connA1.Close()

	// Browser B / Incognito (Session 2): connects without history_sync.
	// Must NOT see Browser A's commands via Up arrow, Ctrl+R, or history.
	connB, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws B failed: %v", err)
	}
	defer func() { _ = connB.Close() }()
	readWSUntil(t, connB, "$ ", 2*time.Second)

	// Ctrl+R for "help" must fail in Browser B.
	sendWSInput(t, connB, "\x12help")
	readWSUntil(t, connB, "(failed reverse-i-search)`help': ", 2*time.Second)
	sendWSInput(t, connB, "\x07") // Ctrl+G cancel search

	// Up arrow must not recall "help", and history command must not show "help".
	sendWSInput(t, connB, "\x1b[Ahistory\r")
	capB := readWSUntil(t, connB, "   1  history", 2*time.Second)
	if strings.Contains(capB.output, "help") || strings.Contains(capB.output, "supersecret") {
		t.Fatalf("Browser B saw leaked history from Browser A: %q", capB.output)
	}

	// Browser A refresh (Session 3): syncs its own localStorage history on open.
	// Server filters sensitive/control entries and only allows one history_sync per session.
	connA2, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws A2 failed: %v", err)
	}
	defer func() { _ = connA2.Close() }()
	readWSUntil(t, connA2, "$ ", 2*time.Second)

	sendWSHistorySync(t, connA2, []string{
		"help",
		"ssh ops@prod-01",
		"PSH_PASSWORD=tampered",
		"ssh \x1b]0;injected\x07",
	})
	// Second history_sync on the same connection must be ignored.
	sendWSHistorySync(t, connA2, []string{"ssh should-be-ignored"})

	// Up arrow recalls newest valid synced entry ("ssh ops@prod-01").
	sendWSInput(t, connA2, "\x1b[A")
	readWSUntil(t, connA2, "$ ssh ops@prod-01", 2*time.Second)

	// Ctrl+R finds "help".
	sendWSInput(t, connA2, "\x03\x12hel")
	readWSUntil(t, connA2, "(reverse-i-search)`hel': help", 2*time.Second)

	// history shows synced valid entries and none of the filtered or second-sync entries.
	sendWSInput(t, connA2, "\x03history\r")
	capA2 := readWSUntil(t, connA2, "ssh ops@prod-01", 2*time.Second)
	for _, forbidden := range []string{"tampered", "injected", "should-be-ignored"} {
		if strings.Contains(capA2.output, forbidden) {
			t.Fatalf("Browser A2 history contained forbidden entry %q: %q", forbidden, capA2.output)
		}
	}

	// history -c clears session memory and instructs client to clear localStorage.
	sendWSInput(t, connA2, "history -c\r")
	capClear := readWSUntil(t, connA2, "History cleared.", 2*time.Second)
	if capClear.historyClears != 1 {
		t.Fatalf("history_clear count = %d, want 1", capClear.historyClears)
	}
	if len(capClear.historyAdded) != 0 {
		t.Fatalf("history -c should not emit history_add, got %v", capClear.historyAdded)
	}

	// Confirm zero history files were created anywhere under server HOME or XDG_CACHE_HOME.
	assertNoServerHistoryFile(t, tmpDir)

	// Flush audit log and verify no passwords, tokens, URL credentials, or raw ESC leaked into command-full audit log.
	_ = connB.Close()
	_ = connA2.Close()
	ts.Close()
	if err := auditLogger.Close(); err != nil {
		t.Fatalf("auditLogger.Close failed: %v", err)
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log %s: %v", auditPath, err)
	}
	auditContent := string(auditBytes)
	for _, tc := range sensitiveInputs {
		if strings.Contains(auditContent, tc.forbidden) {
			t.Fatalf("audit log leaked sensitive value %q:\n%s", tc.forbidden, auditContent)
		}
	}
	if strings.ContainsRune(auditContent, '\x1b') {
		t.Fatalf("audit log contained raw ESC byte:\n%q", auditContent)
	}

	var sawHelp, sawRedacted bool
	for i, line := range strings.Split(strings.TrimSpace(auditContent), "\n") {
		var ev audit.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("audit log line %d invalid JSON (%q): %v", i, line, err)
		}
		if ev.Type == audit.EventCommand {
			if ev.Command == "help" {
				sawHelp = true
			}
			if ev.Command == audit.RedactedCommand {
				sawRedacted = true
			}
		}
	}
	if !sawHelp {
		t.Fatalf("expected normal 'help' command in audit log:\n%s", auditContent)
	}
	if !sawRedacted {
		t.Fatalf("expected sensitive commands to be redacted as %q in audit log:\n%s", audit.RedactedCommand, auditContent)
	}
}
