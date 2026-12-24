package shell

import (
	"reflect"
	"strings"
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
		"ssh\r\nhelp",
		"ssh \x1b[31mred\x1b[0m",
		"\x1b]52;c;YWJj\x07",
		"ssh\x7fhost",
		"ssh\u009bhost",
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

func TestHistoryStoreInMemoryDedupEvictionAndClear(t *testing.T) {
	store := NewHistoryStore(3)
	if store.MaxSize() != 3 {
		t.Fatalf("MaxSize() = %d, want 3", store.MaxSize())
	}

	if got, ok := store.Add("ssh host-a"); !ok || got != "ssh host-a" {
		t.Fatalf("Add(ssh host-a) = (%q, %v), want (%q, true)", got, ok, "ssh host-a")
	}
	if _, ok := store.Add("ssh host-b"); !ok {
		t.Fatal("expected ssh host-b to be added")
	}
	// Sensitive, leading-space, control-sequence, and overlong commands must be rejected.
	if _, ok := store.Add("PSH_PASSWORD=topsecret"); ok {
		t.Fatal("expected sensitive command to be rejected")
	}
	if _, ok := store.Add(" ssh hidden-host"); ok {
		t.Fatal("expected leading-space command to be rejected")
	}
	if _, ok := store.Add("ssh \x1b]0;evil\x07"); ok {
		t.Fatal("expected ANSI escape command to be rejected")
	}
	if _, ok := store.Add(strings.Repeat("a", maxHistoryEntryLen+1)); ok {
		t.Fatal("expected overlong command to be rejected")
	}

	// Re-adding host-a moves it to the end (dedup).
	if _, ok := store.Add("ssh host-a"); !ok {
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

	// Clear must remove all memory entries.
	store.Clear()
	if store.Len() != 0 {
		t.Fatalf("expected 0 entries after clear, got %d", store.Len())
	}
	if got := store.Snapshot(); got != nil {
		t.Fatalf("expected nil snapshot after clear, got %v", got)
	}
}

func TestHistoryStorePrependFiltersAndPreservesExisting(t *testing.T) {
	store := NewHistoryStore(4)
	store.Add("ssh live-session-cmd")

	loaded := store.Prepend([]string{
		"ssh alpha",
		"PSH_PASSWORD=leak",
		"ssh beta",
		" ssh secret",
		"ssh \x1b[31minject",
		"ssh alpha",
		strings.Repeat("x", maxHistoryEntryLen+1),
	})
	if loaded != 3 {
		t.Fatalf("Prepend loaded = %d, want 3 valid entries", loaded)
	}

	// Existing live session command stays newest after deduped synced entries.
	want := []string{"ssh beta", "ssh alpha", "ssh live-session-cmd"}
	if got := store.Snapshot(); !reflect.DeepEqual(got, want) {
		t.Fatalf("snapshot after Prepend = %v, want %v", got, want)
	}

	// Respect maxSize when prepending many entries: newest entries win.
	store2 := NewHistoryStore(2)
	store2.Prepend([]string{"cmd1", "cmd2", "cmd3", "cmd4"})
	want2 := []string{"cmd3", "cmd4"}
	if got := store2.Snapshot(); !reflect.DeepEqual(got, want2) {
		t.Fatalf("bounded Prepend = %v, want %v", got, want2)
	}
}
