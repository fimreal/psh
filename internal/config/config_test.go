package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestExpandTilde(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	if got := expandTilde("~/psh"); got != filepath.Join(home, "psh") {
		t.Fatalf("got %q", got)
	}
	if got := expandTilde("/tmp/psh"); got != "/tmp/psh" {
		t.Fatalf("got %q", got)
	}
}

func TestLoadPasswordsFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "passwords")
	if err := os.WriteFile(path, []byte("one\n# ignored\ntwo\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := loadPasswordsFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"one", "two"}) {
		t.Fatalf("got %#v", got)
	}
}

func TestConfigHasNoServerHistoryFileField(t *testing.T) {
	cfgType := reflect.TypeOf(Config{})
	if _, ok := cfgType.FieldByName("HistoryFile"); ok {
		t.Fatal("Config must not expose HistoryFile; server-side history persistence is disallowed")
	}
	if _, ok := cfgType.FieldByName("HistoryMaxSize"); !ok {
		t.Fatal("Config must retain HistoryMaxSize for per-session history bounding")
	}
}
