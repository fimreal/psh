package shell

import (
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestSession(t *testing.T, store *HistoryStore) *Session {
	t.Helper()
	s := NewSessionWithHistory([]string{"127.0.0.0/8"}, false, false, store)
	s.Start()
	drainOutput(s)
	return s
}

func drainOutput(s *Session) string {
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		select {
		case data := <-s.outputChan:
			b.Write(data)
		default:
			if len(s.readPending) > 0 {
				n := copy(buf, s.readPending)
				s.readPending = s.readPending[n:]
				b.Write(buf[:n])
				continue
			}
			return b.String()
		}
	}
}

func writeAll(t *testing.T, s *Session, input string) string {
	t.Helper()
	if err := s.Write([]byte(input)); err != nil {
		t.Fatalf("Write(%q) failed: %v", input, err)
	}
	return drainOutput(s)
}

func currentLine(s *Session) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.line)
}

func currentCursor(s *Session) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cursor
}

func TestHistoryNavigationBugFixes(t *testing.T) {
	s := newTestSession(t, nil)
	defer s.Close()

	// Regression: single command followed by Up arrow previously did nothing (historyIdx off-by-one).
	writeAll(t, s, "help\r")
	writeAll(t, s, "\x1b[A")
	if got := currentLine(s); got != "help" {
		t.Fatalf("after 1 command + Up: line = %q, want %q", got, "help")
	}

	// Down returns to empty draft.
	writeAll(t, s, "\x1b[B")
	if got := currentLine(s); got != "" {
		t.Fatalf("after Down to draft: line = %q, want empty", got)
	}

	// Add two more commands.
	writeAll(t, s, "clear\r")
	writeAll(t, s, "history\r")

	// Type an unsent draft, then browse up all the way past top boundary and back down.
	writeAll(t, s, "ssh draft")
	writeAll(t, s, "\x1b[A") // history
	if got := currentLine(s); got != "history" {
		t.Fatalf("Up #1 = %q, want %q", got, "history")
	}
	// Multiple arrows in a single packet (previously dropped!).
	writeAll(t, s, "\x1b[A\x1b[A") // clear -> help
	if got := currentLine(s); got != "help" {
		t.Fatalf("Up #2+#3 in one frame = %q, want %q", got, "help")
	}
	// Extra Up at top boundary must stay at oldest entry without corrupting buffer.
	writeAll(t, s, "\x1b[A")
	if got := currentLine(s); got != "help" {
		t.Fatalf("Up at top boundary = %q, want %q", got, "help")
	}
	if cur := currentCursor(s); cur != len("help") {
		t.Fatalf("cursor = %d, want %d", cur, len("help"))
	}

	// Navigate back down via SS3 (\x1bOB) and Ctrl+N.
	writeAll(t, s, "\x1bOB") // clear
	if got := currentLine(s); got != "clear" {
		t.Fatalf("Down (SS3) = %q, want %q", got, "clear")
	}
	writeAll(t, s, "\x0e") // Ctrl+N -> history
	if got := currentLine(s); got != "history" {
		t.Fatalf("Down (Ctrl+N) = %q, want %q", got, "history")
	}
	writeAll(t, s, "\x1b[B") // back to saved draft
	if got := currentLine(s); got != "ssh draft" {
		t.Fatalf("Down to saved draft = %q, want %q", got, "ssh draft")
	}
	// Extra Down at bottom boundary must preserve draft.
	writeAll(t, s, "\x1b[B")
	if got := currentLine(s); got != "ssh draft" {
		t.Fatalf("Down at bottom boundary = %q, want %q", got, "ssh draft")
	}
}

func TestHistoryPreloadedFromStore(t *testing.T) {
	store := NewHistoryStore(filepath.Join(t.TempDir(), "history.json"), 100)
	store.Add("ssh prod-1")
	store.Add("ssh prod-2")

	s := newTestSession(t, store)
	defer s.Close()

	writeAll(t, s, "\x1b[A")
	if got := currentLine(s); got != "ssh prod-2" {
		t.Fatalf("first Up with preloaded store = %q, want %q", got, "ssh prod-2")
	}
	writeAll(t, s, "\x1b[A")
	if got := currentLine(s); got != "ssh prod-1" {
		t.Fatalf("second Up with preloaded store = %q, want %q", got, "ssh prod-1")
	}
}

func TestLineEditingShortcutsAndKillYank(t *testing.T) {
	s := newTestSession(t, nil)
	defer s.Close()

	// Type, move left/right, insert in middle, Ctrl+A/E, UTF-8 support.
	writeAll(t, s, "ssh host")
	writeAll(t, s, "\x1b[D\x1b[D\x1b[D\x1b[D") // before "host"
	writeAll(t, s, "root@")
	if got := currentLine(s); got != "ssh root@host" {
		t.Fatalf("middle insert = %q, want %q", got, "ssh root@host")
	}

	// Ctrl+E -> end, append CJK text, backspace removes full CJK rune.
	writeAll(t, s, "\x05 中文")
	writeAll(t, s, "\x7f")
	if got := currentLine(s); got != "ssh root@host 中" {
		t.Fatalf("UTF-8 backspace = %q, want %q", got, "ssh root@host 中")
	}

	// Ctrl+W deletes previous whitespace-delimited word ("中"), second Ctrl+W deletes "root@host".
	writeAll(t, s, "\x17\x17")
	if got := currentLine(s); got != "ssh " {
		t.Fatalf("double Ctrl+W = %q, want %q", got, "ssh ")
	}
	// Ctrl+Y yanks both consecutively killed words back!
	writeAll(t, s, "\x19")
	if got := currentLine(s); got != "ssh root@host 中" {
		t.Fatalf("Ctrl+Y yank = %q, want %q", got, "ssh root@host 中")
	}

	// Ctrl+A moves to start; Alt+F jumps forward one word ("ssh"); Ctrl+K kills rest of line.
	writeAll(t, s, "\x01\x1bf\x0b")
	if got := currentLine(s); got != "ssh" {
		t.Fatalf("Ctrl+A + Alt+F + Ctrl+K = %q, want %q", got, "ssh")
	}
	// Ctrl+Y pastes the killed suffix back.
	writeAll(t, s, "\x19")
	if got := currentLine(s); got != "ssh root@host 中" {
		t.Fatalf("Ctrl+Y after Ctrl+K = %q, want %q", got, "ssh root@host 中")
	}

	// Ctrl+U kills from cursor to start; Ctrl+Y restores it.
	writeAll(t, s, "\x15")
	if got := currentLine(s); got != "" {
		t.Fatalf("Ctrl+U = %q, want empty", got)
	}
	writeAll(t, s, "\x19")
	if got := currentLine(s); got != "ssh root@host 中" {
		t.Fatalf("Ctrl+Y after Ctrl+U = %q, want %q", got, "ssh root@host 中")
	}

	// Delete forward via Delete key (\x1b[3~) and Ctrl+D on non-empty line.
	writeAll(t, s, "\x01\x1b[3~\x04")
	if got := currentLine(s); got != "h root@host 中" {
		t.Fatalf("Delete + Ctrl+D = %q, want %q", got, "h root@host 中")
	}

	// Undo via Ctrl+_ (0x1f).
	writeAll(t, s, "\x1f")
	if got := currentLine(s); got != "sh root@host 中" {
		t.Fatalf("Ctrl+_ undo = %q, want %q", got, "sh root@host 中")
	}

	// Ctrl+L clears screen while keeping current input line intact.
	out := writeAll(t, s, "\x0c")
	if !strings.Contains(out, "\x1b[2J\x1b[H") {
		t.Fatalf("Ctrl+L did not emit screen clear: %q", out)
	}
	if got := currentLine(s); got != "sh root@host 中" {
		t.Fatalf("Ctrl+L altered line = %q", got)
	}
}

func TestReverseIncrementalSearch(t *testing.T) {
	store := NewHistoryStore("", 100)
	store.Add("ssh root@prod-1")
	store.Add("help")
	store.Add("ssh admin@prod-2")
	store.Add("clear")

	s := newTestSession(t, store)
	defer s.Close()

	// Type draft then enter Ctrl+R.
	writeAll(t, s, "draft")
	out := writeAll(t, s, "\x12prod")
	if !strings.Contains(out, "(reverse-i-search)`prod': ssh admin@prod-2") {
		t.Fatalf("Ctrl+R output = %q, expected match ssh admin@prod-2", out)
	}

	// Press Ctrl+R again to cycle to older match.
	out = writeAll(t, s, "\x12")
	if !strings.Contains(out, "(reverse-i-search)`prod': ssh root@prod-1") {
		t.Fatalf("second Ctrl+R output = %q, expected match ssh root@prod-1", out)
	}

	// Press Ctrl+S to search forward back to newer match.
	out = writeAll(t, s, "\x13")
	if !strings.Contains(out, "(reverse-i-search)`prod': ssh admin@prod-2") {
		t.Fatalf("Ctrl+S output = %q, expected match ssh admin@prod-2", out)
	}

	// Unmatched query displays failed reverse-i-search.
	out = writeAll(t, s, "zzz")
	if !strings.Contains(out, "(failed reverse-i-search)`prodzzz': ") {
		t.Fatalf("failed search output = %q", out)
	}

	// Backspace removes 'zzz' and recovers match.
	out = writeAll(t, s, "\x7f\x7f\x7f")
	if !strings.Contains(out, "(reverse-i-search)`prod': ssh admin@prod-2") {
		t.Fatalf("after backspace output = %q", out)
	}

	// Ctrl+G cancels search and restores original draft.
	writeAll(t, s, "\x07")
	if got := currentLine(s); got != "draft" {
		t.Fatalf("after Ctrl+G line = %q, want %q", got, "draft")
	}

	// Enter search again, accept with Esc to edit.
	writeAll(t, s, "\x12prod-1\x1b")
	if got := currentLine(s); got != "ssh root@prod-1" {
		t.Fatalf("after Esc accept line = %q, want %q", got, "ssh root@prod-1")
	}

	// Enter search and execute immediately with Enter.
	writeAll(t, s, "\x03") // clear current line
	out = writeAll(t, s, "\x12hel\r")
	if !strings.Contains(out, "Available Commands:") {
		t.Fatalf("Ctrl+R + Enter should execute matched help command, got: %q", out)
	}
}

func TestCtrlCAndCtrlDAndClearAndHistoryCommand(t *testing.T) {
	store := NewHistoryStore(filepath.Join(t.TempDir(), "history.json"), 100)
	s := newTestSession(t, store)
	defer s.Close()

	// Ctrl+C cancels current input and shows fresh prompt.
	writeAll(t, s, "ssh wrong-host")
	out := writeAll(t, s, "\x03")
	if !strings.Contains(out, "^C\r\n$ ") {
		t.Fatalf("Ctrl+C output = %q, want ^C and fresh prompt", out)
	}
	if got := currentLine(s); got != "" {
		t.Fatalf("after Ctrl+C line = %q, want empty", got)
	}

	// clear should place prompt at top-left without stray leading blank line.
	out = writeAll(t, s, "clear\r")
	if !strings.Contains(out, "\x1b[2J\x1b[H$ ") {
		t.Fatalf("clear output = %q, want \\x1b[2J\\x1b[H$ ", out)
	}

	// history displays saved commands, and history -c clears both memory and disk.
	writeAll(t, s, "help\r")
	out = writeAll(t, s, "history\r")
	if !strings.Contains(out, "clear") || !strings.Contains(out, "help") {
		t.Fatalf("history output missing commands: %q", out)
	}

	out = writeAll(t, s, "history -c\r")
	if !strings.Contains(out, "History cleared.") {
		t.Fatalf("history -c output = %q", out)
	}
	if store.Len() != 0 {
		t.Fatalf("store len after history -c = %d, want 0", store.Len())
	}

	// Ctrl+D on empty line exits session cleanly and delivers Goodbye before EOF.
	if err := s.Write([]byte{0x04}); err != nil {
		t.Fatalf("Ctrl+D write failed: %v", err)
	}
	var all strings.Builder
	buf := make([]byte, 256)
	for {
		n, err := s.Read(buf)
		if n > 0 {
			all.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Read failed: %v", err)
		}
	}
	if !strings.Contains(all.String(), "Goodbye!") {
		t.Fatalf("Ctrl+D output = %q, want Goodbye!", all.String())
	}

	// Concurrent Close must never panic.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Close()
		}()
	}
	wg.Wait()
}

func TestPasswordPromptSafetyAndCancellation(t *testing.T) {
	store := NewHistoryStore(filepath.Join(t.TempDir(), "history.json"), 100)
	s := newTestSession(t, store)
	defer s.Close()

	s.promptPassword()
	drainOutput(s)
	if !s.IsAwaitingPassword() {
		t.Fatal("expected IsAwaitingPassword() == true")
	}

	// Typing password + UTF-8 backspace must not echo anything.
	out := writeAll(t, s, "s3cr3t中\x7f")
	if out != "" {
		t.Fatalf("password input leaked output: %q", out)
	}

	// Ctrl+C cancels password prompt and returns cleanly to "$ ".
	out = writeAll(t, s, "\x03")
	if !strings.Contains(out, "^C\r\n$ ") {
		t.Fatalf("Ctrl+C during password prompt = %q, want ^C\\r\\n$ ", out)
	}
	if s.IsAwaitingPassword() {
		t.Fatal("expected IsAwaitingPassword() == false after Ctrl+C")
	}
	if store.Len() != 0 {
		t.Fatalf("password must never be written to history store, got len=%d", store.Len())
	}
}

func TestStreamingParserEdgeCasesAndTabComplete(t *testing.T) {
	s := newTestSession(t, nil)
	defer s.Close()

	s.mu.Lock()
	s.hosts["prod-api"] = HostConfig{Name: "prod-api", Hostname: "10.0.0.1", User: "ops", Port: 22}
	s.hosts["prod-db"] = HostConfig{Name: "prod-db", Hostname: "10.0.0.2", User: "ops", Port: 22}
	s.mu.Unlock()

	// Split UTF-8 character ("中" = E4 B8 AD) across two frames.
	writeAll(t, s, string([]byte{0xE4, 0xB8}))
	writeAll(t, s, string([]byte{0xAD}))
	if got := currentLine(s); got != "中" {
		t.Fatalf("split UTF-8 = %q, want %q", got, "中")
	}

	// Unknown CSI (F5 = \x1b[15~) and OSC (\x1b]0;title\x07) must be ignored cleanly.
	writeAll(t, s, "\x1b[15~\x1b]0;title\x07")
	if got := currentLine(s); got != "中" {
		t.Fatalf("unknown escape leaked into line = %q, want %q", got, "中")
	}

	// Bracketed paste inserts text safely and strips embedded Ctrl+C.
	writeAll(t, s, "\x03")
	writeAll(t, s, "\x1b[200~ssh \x03prod\x1b[201~")
	if got := currentLine(s); got != "ssh prod" {
		t.Fatalf("bracketed paste = %q, want %q", got, "ssh prod")
	}

	// Tab completion: LCP completes "ssh prod-", double Tab lists both hosts.
	writeAll(t, s, "\t")
	if got := currentLine(s); got != "ssh prod-" {
		t.Fatalf("Tab LCP = %q, want %q", got, "ssh prod-")
	}
	writeAll(t, s, "\t")
	out := writeAll(t, s, "\t")
	if !strings.Contains(out, "prod-api") || !strings.Contains(out, "prod-db") {
		t.Fatalf("double Tab did not list hosts: %q", out)
	}

	// Split CSI arrow sequence across two frames.
	writeAll(t, s, "\x03")
	writeAll(t, s, "help\r")
	writeAll(t, s, "\x1b[")
	writeAll(t, s, "A")
	if got := currentLine(s); got != "help" {
		t.Fatalf("split CSI Up = %q, want %q", got, "help")
	}

	// CRLF must execute command only once.
	writeAll(t, s, "\x03")
	out = writeAll(t, s, "help\r\n")
	if strings.Count(out, "Available Commands:") != 1 {
		t.Fatalf("CRLF executed help %d times, want 1", strings.Count(out, "Available Commands:"))
	}
}

func TestResizeAndCursorPositionMeasurement(t *testing.T) {
	// Exact-width wrap and CJK boundary wrap checks.
	row, col, pending := cursorPosAfterText("$ 12345678", 10)
	if row != 0 || col != 9 || !pending {
		t.Fatalf("exact cols wrap = (%d,%d,%v), want (0,9,true)", row, col, pending)
	}
	row, col, pending = cursorPosAfterText("$ 123456789", 10)
	if row != 1 || col != 1 || pending {
		t.Fatalf("overflow 1 char = (%d,%d,%v), want (1,1,false)", row, col, pending)
	}
	// 9 ASCII cells + 1 wide CJK char (width 2) in 10 cols: CJK wraps to row 1, col 2.
	row, col, pending = cursorPosAfterText("$ 1234567中", 10)
	if row != 1 || col != 2 || pending {
		t.Fatalf("CJK wrap = (%d,%d,%v), want (1,2,false)", row, col, pending)
	}

	// Resize in local shell redraws cleanly and clamps invalid dimensions.
	s := newTestSession(t, nil)
	defer s.Close()
	writeAll(t, s, "ssh root@very-long-hostname.example.com")
	if err := s.Resize(20, 10); err != nil {
		t.Fatalf("Resize failed: %v", err)
	}
	out := drainOutput(s)
	if !strings.Contains(out, "ssh root@very-long-hostname.example.com") {
		t.Fatalf("Resize did not redraw active local line: %q", out)
	}
	if err := s.Resize(0, -5); err != nil {
		t.Fatalf("Resize with invalid dims failed: %v", err)
	}
	s.mu.Lock()
	cols, rows := s.cols, s.rows
	s.mu.Unlock()
	if cols != 80 || rows != 24 {
		t.Fatalf("invalid resize dims = (%d,%d), want (80,24)", cols, rows)
	}

	// Verify SSH connection cancellation via Ctrl+C works cleanly.
	writeAll(t, s, "\x03")
	ctxDone := make(chan struct{})
	s.setConnecting(true, func() { close(ctxDone) })
	if err := s.Write([]byte{0x03}); err != nil {
		t.Fatalf("Ctrl+C during connecting failed: %v", err)
	}
	select {
	case <-ctxDone:
	case <-time.After(time.Second):
		t.Fatal("Ctrl+C did not invoke cancelConnect")
	}
}
