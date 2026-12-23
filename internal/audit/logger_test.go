package audit

import (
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
