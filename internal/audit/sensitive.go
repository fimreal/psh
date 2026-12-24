package audit

import "strings"

// RedactedCommand replaces sensitive commands in audit logs so credentials never leak
// while preserving an audit record that a command was executed.
const RedactedCommand = "[REDACTED]"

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
// and redacted in audit logs to prevent leaking passwords, tokens, private keys,
// or injecting terminal/log control sequences.
func IsSensitiveCommand(raw string) bool {
	if raw == "" {
		return true
	}
	// Classic HISTCONTROL=ignorespace convention: leading whitespace skips history/audit details.
	if raw[0] == ' ' || raw[0] == '\t' {
		return true
	}
	// Reject NUL, ANSI/OSC escapes, newlines, and other C0/C1 control characters.
	for _, r := range raw {
		if (r < 0x20 && r != '\t') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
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
