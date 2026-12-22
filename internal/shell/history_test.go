package shell

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func TestIsSensitiveCommand(t *testing.T) {
	allowed := []string{
		"help",
		"clear",
		"exit",
		"history",
		"history -c",
		"ssh root@192.168.1.1",
		"ssh -p 2222 admin@server.com",
		"ssh -p2222 admin@server.com",
		"ssh admin@server.com:2222",
		"ssh my-pass-host",
		"ssh user@pass.example.com",
		"ssh prod-web-01",
	}
	for _, cmd := range allowed {
		if IsSensitiveCommand(cmd) {
			t.Errorf("expected command %q to be allowed, but flagged as sensitive", cmd)
		}
	}

	blocked := []string{
		"",
		"   ",
		" ssh root@10.0.0.1",
		"\tssh root@10.0.0.1",
		"ssh\x00root@host",
		"sshpass -p hunter2 ssh root@10.0.0.1",
		"/usr/bin/sshpass -p secret ssh root@10.0.0.1",
		"PSH_PASSWORD=secret",
		"export MY_API_TOKEN=tok_12345",
		"SECRET_KEY=abcdef",
		"token=abc123",
		"password=my-secret",
		"ssh --password mypass host",
		"cmd --token=eyJhbGciOiJIUzI1NiJ9",
		"cmd --api-key 12345",
		"curl -H 'Authorization: Bearer secret123' https://example.com",
		"https://admin:s3cr3t@git.example.com/repo.git",
		"ssh://root:hunter2@10.0.0.1:22",
		"-----BEGIN OPENSSH PRIVATE KEY-----",
	}
	for _, cmd := range blocked {
		if !IsSensitiveCommand(cmd) {
			t.Errorf("expected command %q to be blocked as sensitive, but allowed", cmd)
		}
	}
}

func TestHistoryStorePersistenceAndReload(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, "psh", "history.json")

	store := NewHistoryStore(histPath, 3)
	if !store.Add("ssh host-a") {
		t.Fatal("expected ssh host-a to be added")
	}
	if !store.Add("ssh host-b") {
		t.Fatal("expected ssh host-b to be added")
	}
	// Sensitive commands must be rejected.
	if store.Add("PSH_PASSWORD=topsecret") {
		t.Fatal("expected sensitive command to be rejected")
	}
	if store.Add(" ssh hidden-host") {
		t.Fatal("expected leading-space command to be rejected")
	}
	// Re-adding host-a moves it to the end (dedup).
	if !store.Add("ssh host-a") {
		t.Fatal("expected ssh host-a re-add to succeed")
	}
	want := []string{"ssh host-b", "ssh host-a"}
	if got := store.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot after dedup = %v, want %v", got, want)
	}

	// Exceed maxSize=3: oldest entry should be evicted.
	store.Add("ssh host-c")
	store.Add("ssh host-d")
	want = []string{"ssh host-a", "ssh host-c", "ssh host-d"}
	if got := store.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot after eviction = %v, want %v", got, want)
	}

	// Check restrictive file permissions on Unix.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(histPath)
		if err != nil {
			t.Fatalf("stat history file: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0600 {
			t.Errorf("history file perm = %o, want 0600", perm)
		}
	}

	// Reload in a fresh HistoryStore instance.
	reloaded := NewHistoryStore(histPath, 10)
	if got := reloaded.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("reloaded snapshot = %v, want %v", got, want)
	}

	// Clear must remove memory and disk entries.
	if err := reloaded.Clear(); err != nil {
		t.Fatalf("Clear() failed: %v", err)
	}
	if reloaded.Len() != 0 {
		t.Fatalf("expected 0 entries after clear, got %d", reloaded.Len())
	}
	reloaded2 := NewHistoryStore(histPath, 10)
	if reloaded2.Len() != 0 {
		t.Fatalf("expected 0 persisted entries after clear, got %d", reloaded2.Len())
	}
}

func TestHistoryStoreLegacyPlainTextLoad(t *testing.T) {
	dir := t.TempDir()
	histPath := filepath.Join(dir, "history")
	content := "ssh alpha\nPSH_PASSWORD=leak\nssh beta\n ssh secret\nssh alpha\n"
	if err := os.WriteFile(histPath, []byte(content), 0600); err != nil {
		t.Fatalf("write legacy file: %v", err)
	}

	store := NewHistoryStore(histPath, 50)
	want := []string{"ssh beta", "ssh alpha"}
	if got := store.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("legacy load = %v, want %v", got, want)
	}
}

func TestHistoryStoreReadOnlyFallback(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatalf("write blocker: %v", err)
	}
	unwritable := filepath.Join(blocker, "history.json")

	store := NewHistoryStore(unwritable, 10)
	if !store.Add("ssh fallback-host") {
		t.Fatal("expected Add to succeed in memory even when disk path is unwritable")
	}
	want := []string{"ssh fallback-host"}
	if got := store.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot = %v, want %v", got, want)
	}
}
