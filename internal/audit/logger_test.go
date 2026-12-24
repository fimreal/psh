package audit

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSanitizeForLog(t *testing.T) {
	if got := sanitizeForLog("a\n\t中"); got != "a\t" {
		t.Fatalf("sanitizeForLog() = %q", got)
	}
}

func TestExtractCommandName(t *testing.T) {
	for input, want := range map[string]string{" ls -la ": "ls", "sudo cat /tmp/a": "sudo cat", "a x | b y": "a | b", "   ": ""} {
		if got := extractCommandName(input); got != want {
			t.Errorf("extractCommandName(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestLogCommandLevels(t *testing.T) {
	for _, tc := range []struct {
		level Level
		want  string
	}{{LevelCommand, "ls"}, {LevelCommandFull, "ls -la"}, {LevelConnection, ""}} {
		t.Run(string(tc.level), func(t *testing.T) {
			path := t.TempDir() + "/audit.jsonl"
			file, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			logger := &Logger{path: path, level: tc.level, file: file, isStdout: true}
			if err := logger.LogCommand("s", "", "ls -la"); err != nil {
				t.Fatal(err)
			}
			if err := logger.Close(); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(data), `"command":"`+tc.want+`"`); got != (tc.want != "") {
				t.Fatalf("unexpected log %s", data)
			}
		})
	}
}

func TestLogCommandRedactsSensitiveAndInjectionInputs(t *testing.T) {
	cases := []struct {
		name      string
		cmd       string
		forbidden string
	}{
		{"env password", "PSH_PASSWORD=supersecret", "supersecret"},
		{"export token", "export MY_API_TOKEN=tok_audit_999", "tok_audit_999"},
		{"password flag", "ssh --password flag_secret host", "flag_secret"},
		{"token flag", "curl --token=eyJhbGciOiJIUzI1NiJ9 https://example.com", "eyJhbGciOiJIUzI1NiJ9"},
		{"bearer header", "curl -H 'Authorization: Bearer bearer_secret' https://example.com", "bearer_secret"},
		{"url creds", "git clone https://admin:url_s3cr3t@git.example.com/repo.git", "url_s3cr3t"},
		{"sshpass", "sshpass -p hunter2 ssh root@10.0.0.1", "hunter2"},
		{"leading space", " ssh hidden-host-99", "hidden-host-99"},
		{"pem header", "echo '-----BEGIN OPENSSH PRIVATE KEY-----'", "OPENSSH PRIVATE KEY"},
		{"newline log injection", "help\n{\"type\":\"connection\",\"command\":\"fake\"}", "fake"},
		{"ansi escape injection", "help \x1b]52;c;YWJj\x07", "\x1b"},
	}

	for _, level := range []Level{LevelCommand, LevelCommandFull} {
		t.Run(string(level), func(t *testing.T) {
			path := t.TempDir() + "/audit.jsonl"
			logger, err := NewLogger(path, level)
			if err != nil {
				t.Fatalf("NewLogger failed: %v", err)
			}

			// Normal command still logs normally.
			if err := logger.LogCommand("sess-1", "", "ssh prod-web-01"); err != nil {
				t.Fatalf("LogCommand normal failed: %v", err)
			}
			// Whitespace-only input is skipped completely.
			if err := logger.LogCommand("sess-1", "", "   "); err != nil {
				t.Fatalf("LogCommand blank failed: %v", err)
			}
			for _, tc := range cases {
				if err := logger.LogCommand("sess-1", "", tc.cmd); err != nil {
					t.Fatalf("LogCommand(%s) failed: %v", tc.name, err)
				}
			}
			if err := logger.Close(); err != nil {
				t.Fatalf("Close failed: %v", err)
			}

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read audit log: %v", err)
			}
			content := string(raw)

			for _, tc := range cases {
				if strings.Contains(content, tc.forbidden) {
					t.Fatalf("audit log (%s) leaked %s (%q):\n%s", level, tc.name, tc.forbidden, content)
				}
			}
			if strings.ContainsRune(content, '\x1b') {
				t.Fatalf("audit log (%s) contained raw ESC byte:\n%q", level, content)
			}

			lines := strings.Split(strings.TrimSpace(content), "\n")
			wantLines := 1 + len(cases)
			if len(lines) != wantLines {
				t.Fatalf("audit log (%s) line count = %d, want %d:\n%s", level, len(lines), wantLines, content)
			}

			redactedCount := 0
			for i, line := range lines {
				var ev Event
				if err := json.Unmarshal([]byte(line), &ev); err != nil {
					t.Fatalf("audit log line %d is not valid JSON (%q): %v", i, line, err)
				}
				if i == 0 {
					wantCmd := "ssh"
					if level == LevelCommandFull {
						wantCmd = "ssh prod-web-01"
					}
					if ev.Command != wantCmd {
						t.Fatalf("first event command = %q, want %q", ev.Command, wantCmd)
					}
				} else if ev.Command == RedactedCommand {
					redactedCount++
				} else {
					t.Fatalf("sensitive case %d (%s) logged as %q, want %q", i-1, cases[i-1].name, ev.Command, RedactedCommand)
				}
			}
			if redactedCount != len(cases) {
				t.Fatalf("redactedCount = %d, want %d", redactedCount, len(cases))
			}
		})
	}
}
