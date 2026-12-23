package shell

import "testing"

func TestParseSSHArgs(t *testing.T) {
	for _, tc := range []struct {
		args   []string
		target string
		port   int
	}{
		{[]string{"user@host"}, "user@host", 0},
		{[]string{"-p", "2222", "host"}, "host", 2222},
		{[]string{"-p2222", "user@host"}, "user@host", 2222},
		{[]string{"-p", "bad", "host"}, "host", 0},
	} {
		target, port := parseSSHArgs(tc.args)
		if target != tc.target || port != tc.port {
			t.Errorf("parseSSHArgs(%v) = %q,%d", tc.args, target, port)
		}
	}
}
