package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fimreal/psh/internal/audit"
	"github.com/fimreal/psh/internal/auth"
	"github.com/fimreal/psh/internal/shell"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/websocket"
)

func readWSUntil(t *testing.T, conn *websocket.Conn, substr string, timeout time.Duration) string {
	t.Helper()
	var acc strings.Builder
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage error waiting for %q (got %q): %v", substr, acc.String(), err)
		}
		var resp WSResponse
		if err := json.Unmarshal(raw, &resp); err == nil && resp.Type == "output" {
			decoded, err := decodeBase64(resp.Data)
			if err == nil {
				acc.Write(decoded)
			}
		} else {
			acc.Write(raw)
		}
		if strings.Contains(acc.String(), substr) {
			return acc.String()
		}
	}
	t.Fatalf("timed out waiting for %q; accumulated output: %q", substr, acc.String())
	return ""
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

func TestWebSocketLocalShellHistoryCacheAndShortcuts(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tmpDir := t.TempDir()
	histPath := filepath.Join(tmpDir, "history.json")
	auditPath := filepath.Join(tmpDir, "audit.jsonl")

	historyStore := shell.NewHistoryStore(histPath, 100)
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

	handler := NewHandler(authSvc, auditLogger, 3600, limiter, sessMgr, []string{"127.0.0.0/8"}, false, false, true, historyStore)
	SetupWebSocketOrigins([]string{"*"})

	r := gin.New()
	r.GET("/ws/terminal", handler.TerminalWSHandler)

	ts := httptest.NewServer(r)
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/terminal"

	// Session 1: execute a command, verify Up-arrow, Ctrl+W/Ctrl+Y, and exit.
	conn1, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws #1 failed: %v", err)
	}
	readWSUntil(t, conn1, "$ ", 2*time.Second)

	sendWSInput(t, conn1, "help\r")
	readWSUntil(t, conn1, "Available Commands:", 2*time.Second)

	// Up arrow should recall "help", Ctrl+W deletes it, Ctrl+Y restores it.
	sendWSInput(t, conn1, "\x1b[A")
	readWSUntil(t, conn1, "$ help", 2*time.Second)

	sendWSInput(t, conn1, "\x17\x19")
	readWSUntil(t, conn1, "$ help", 2*time.Second)

	// Sensitive command must not be cached to disk.
	sendWSInput(t, conn1, "\x03PSH_PASSWORD=supersecret\r")
	readWSUntil(t, conn1, "Unknown command:", 2*time.Second)

	// Exit cleanly with Ctrl+D.
	sendWSInput(t, conn1, "\x04")
	readWSUntil(t, conn1, "Goodbye!", 2*time.Second)
	_ = conn1.Close()

	// Session 2: new tab immediately sees persisted history via Ctrl+R and Up arrow.
	conn2, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws #2 failed: %v", err)
	}
	defer func() { _ = conn2.Close() }()
	readWSUntil(t, conn2, "$ ", 2*time.Second)

	sendWSInput(t, conn2, "\x12hel")
	readWSUntil(t, conn2, "(reverse-i-search)`hel': help", 2*time.Second)

	// Verify history file exists and never contains sensitive data.
	data, err := os.ReadFile(histPath)
	if err != nil {
		t.Fatalf("read history cache file: %v", err)
	}
	content := string(data)
	if !strings.Contains(content, `"help"`) {
		t.Fatalf("history file missing 'help': %s", content)
	}
	if strings.Contains(content, "supersecret") {
		t.Fatalf("history file leaked sensitive password: %s", content)
	}
}
