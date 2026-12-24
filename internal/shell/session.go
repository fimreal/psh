package shell

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	log "github.com/fimreal/goutils/ezap"
	"golang.org/x/crypto/ssh"
)

// HostConfig represents an SSH host configuration
type HostConfig struct {
	Name         string
	Hostname     string
	User         string
	Port         int
	IdentityFile string
}

type Session struct {
	sshClient *ssh.Client
	sshSess   *ssh.Session
	sshStdin  io.WriteCloser
	sshStdout io.Reader

	outputChan  chan []byte
	readPending []byte
	done        chan struct{}
	closeOnce   sync.Once
	mu          sync.Mutex
	cols        int
	rows        int
	hosts       map[string]HostConfig

	// Local line editor state
	parser      inputParser
	line        []rune
	cursor      int
	renderedRow int
	killBuf     []rune
	lastWasKill bool
	undoStack   []editSnapshot
	tabPressed  bool

	// Reverse incremental search state (Ctrl+R / Ctrl+S)
	searchMode       bool
	searchQuery      []rune
	searchIdx        int
	searchMatch      string
	searchFailed     bool
	searchOrigLine   []rune
	searchOrigCursor int

	// Password prompt state
	awaitingPassword bool
	passwordBuf      []rune
	pendingSSHUser   string
	pendingSSHHost   string
	pendingSSHPort   int
	pendingSigners   []ssh.Signer

	// SSH connection cancellation
	connecting      bool
	cancelConnect   context.CancelFunc
	connectCancelMu sync.Mutex

	// SSH security
	sshBlacklist      []*net.IPNet
	strictHostKey     bool // Reject unknown hosts instead of auto-accepting
	showHostKeyDigest bool // Show fingerprint when connecting

	// Command history (strictly private to this session, in-memory only)
	history    *HistoryStore
	cmdHistory []string
	historyIdx int
	savedLine  string // line saved before browsing history

	// Callbacks
	OnSSHConnect   func(host string)
	OnHistoryAdd   func(cmd string)
	OnHistoryClear func()
}

// NewSession creates a restricted shell session with private in-memory history.
func NewSession(blacklist []string, strictHostKey, showHostKeyDigest bool) *Session {
	return NewSessionWithHistoryMax(blacklist, strictHostKey, showHostKeyDigest, defaultHistoryMaxSize)
}

// NewSessionWithHistoryMax creates a restricted shell session with private in-memory history
// bounded to historyMaxSize entries. History is never shared across sessions or persisted on disk.
func NewSessionWithHistoryMax(blacklist []string, strictHostKey, showHostKeyDigest bool, historyMaxSize int) *Session {
	s := &Session{
		outputChan:        make(chan []byte, 256),
		done:              make(chan struct{}),
		cols:              80,
		rows:              24,
		hosts:             make(map[string]HostConfig),
		sshBlacklist:      parseBlacklist(blacklist),
		strictHostKey:     strictHostKey,
		showHostKeyDigest: showHostKeyDigest,
		history:           NewHistoryStore(historyMaxSize),
		searchIdx:         -1,
	}
	s.loadSSHConfig()
	return s
}

// LoadHistory imports client-provided command history (e.g. from browser localStorage)
// into this session's private in-memory history. Ignored once SSH is connected.
func (s *Session) LoadHistory(entries []string) int {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sshClient != nil {
		return 0
	}

	oldLen := len(s.cmdHistory)
	atBottom := s.historyIdx == oldLen
	loaded := s.history.Prepend(entries)
	if loaded == 0 {
		return 0
	}

	s.cmdHistory = s.history.Snapshot()
	if atBottom {
		s.historyIdx = len(s.cmdHistory)
	} else if s.historyIdx > len(s.cmdHistory) {
		s.historyIdx = len(s.cmdHistory)
	}
	return loaded
}

func (s *Session) emit(data []byte) {
	if len(data) == 0 {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case s.outputChan <- cp:
	case <-s.done:
	}
}

func (s *Session) closeDone() {
	s.closeOnce.Do(func() {
		close(s.done)
	})
}

// IsAwaitingPassword reports whether the session is currently reading an SSH password.
func (s *Session) IsAwaitingPassword() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.awaitingPassword
}

func (s *Session) isConnecting() bool {
	s.connectCancelMu.Lock()
	defer s.connectCancelMu.Unlock()
	return s.connecting
}

// parseBlacklist converts CIDR strings to IPNet slices
func parseBlacklist(cidrs []string) []*net.IPNet {
	var nets []*net.IPNet
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			log.Warnw("Invalid CIDR in SSH blacklist", "cidr", cidr, "error", err)
			continue
		}
		nets = append(nets, ipNet)
	}
	return nets
}

// isBlacklisted checks if an IP address is in the blacklist
func (s *Session) isBlacklisted(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		// Try to resolve hostname
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return false
		}
		ip = ips[0]
	}

	for _, ipNet := range s.sshBlacklist {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// Start begins the shell interaction
func (s *Session) Start() {
	s.printWelcome()
}

var helpText = "\r\nAvailable Commands:\r\n\r\n" +
	"  ssh user@host[:port]       Connect with SSH key\r\n" +
	"  ssh hostname               Connect using ~/.ssh/config\r\n" +
	"  history [-c]               Show or clear command history\r\n" +
	"  help                       Show this help\r\n" +
	"  clear                      Clear screen\r\n" +
	"  exit                       Close session\r\n\r\n" +
	"Shortcuts:\r\n" +
	"  Up/Down, Ctrl+P/N          Browse command history\r\n" +
	"  Ctrl+R / Ctrl+S            Reverse / forward history search\r\n" +
	"  Ctrl+A/E, Left/Right       Move cursor (Alt+B/F by word)\r\n" +
	"  Ctrl+W/U/K, Ctrl+Y         Kill word/line & yank (paste)\r\n" +
	"  Ctrl+L, Ctrl+C, Ctrl+D     Clear screen, cancel line, delete/exit\r\n" +
	"  Tab                        Autocomplete command or SSH host\r\n\r\n"

func (s *Session) printWelcome() {
	s.emit([]byte("psh - WebSSH Shell\r\n" + helpText + localPrompt))
}

func (s *Session) loadSSHConfig() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}

	configPath := filepath.Join(home, ".ssh", "config")
	file, err := os.Open(configPath)
	if err != nil {
		return
	}
	defer func() { _ = file.Close() }()

	var currentHost *HostConfig

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}

		keyword := strings.ToLower(parts[0])
		value := parts[1]

		switch keyword {
		case "host":
			if currentHost != nil {
				s.hosts[currentHost.Name] = *currentHost
			}
			currentHost = &HostConfig{
				Name:     value,
				Hostname: value,
				Port:     22,
			}
		case "hostname":
			if currentHost != nil {
				currentHost.Hostname = value
			}
		case "user":
			if currentHost != nil {
				currentHost.User = value
			}
		case "port":
			if currentHost != nil {
				if _, err := fmt.Sscanf(value, "%d", &currentHost.Port); err != nil {
					currentHost.Port = 22
				}
			}
		case "identityfile":
			if currentHost != nil && len(parts) > 1 {
				path := parts[1]
				if strings.HasPrefix(path, "~") {
					path = filepath.Join(home, path[1:])
				}
				currentHost.IdentityFile = path
			}
		}
	}

	if currentHost != nil {
		s.hosts[currentHost.Name] = *currentHost
	}
}

// Write handles user input
func (s *Session) Write(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	select {
	case <-s.done:
		return io.EOF
	default:
	}

	// Pass through directly once connected to remote SSH host.
	if s.sshClient != nil {
		if s.sshStdin != nil {
			if _, err := s.sshStdin.Write(data); err != nil {
				return err
			}
		}
		return nil
	}

	// While dialing/handshaking SSH, only Ctrl+C cancels; drop stray typing.
	if s.isConnecting() {
		if bytes.Contains(data, []byte{0x03}) {
			s.connectCancelMu.Lock()
			if s.cancelConnect != nil {
				s.cancelConnect()
				s.cancelConnect = nil
			}
			s.connectCancelMu.Unlock()
		}
		return nil
	}

	// Handle password input (never echo, never store in history).
	if s.awaitingPassword {
		events := s.parser.Feed(data)
		for _, ev := range events {
			switch ev.kind {
			case keyEnter:
				password := string(s.passwordBuf)
				s.passwordBuf = nil
				s.savedLine = ""
				s.awaitingPassword = false
				s.renderedRow = 0
				s.emit([]byte("\r\n"))
				s.setConnecting(true, nil)
				go s.connectWithPassword(password)
				return nil
			case keyCtrlC, keyCtrlD:
				s.passwordBuf = nil
				s.savedLine = ""
				s.awaitingPassword = false
				s.pendingSSHUser = ""
				s.pendingSSHHost = ""
				s.pendingSSHPort = 0
				s.pendingSigners = nil
				s.renderedRow = 0
				s.emit([]byte("^C\r\n" + localPrompt))
				return nil
			case keyBackspace:
				if len(s.passwordBuf) > 0 {
					s.passwordBuf = s.passwordBuf[:len(s.passwordBuf)-1]
				}
			case keyCtrlU:
				s.passwordBuf = nil
			case keyRune:
				s.passwordBuf = append(s.passwordBuf, ev.r)
			}
		}
		return nil
	}

	events := s.parser.Feed(data)
	for _, ev := range events {
		select {
		case <-s.done:
			return nil
		default:
		}
		if s.isConnecting() || s.awaitingPassword || s.sshClient != nil {
			break
		}
		if s.searchMode {
			s.handleSearchEvent(ev)
		} else {
			s.handleNormalEvent(ev)
		}
	}

	return nil
}

func (s *Session) setConnecting(connecting bool, cancel context.CancelFunc) {
	s.connectCancelMu.Lock()
	s.connecting = connecting
	s.cancelConnect = cancel
	s.connectCancelMu.Unlock()
}

// dispatchCommand runs local built-in commands synchronously and launches SSH asynchronously.
// Caller holds s.mu.
func (s *Session) dispatchCommand(cmd string) {
	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		s.printPrompt()
		return
	}

	switch parts[0] {
	case "help", "?":
		s.showHelp()
	case "exit", "quit", "logout":
		s.emit([]byte("\r\nGoodbye!\r\n"))
		s.closeDone()
	case "history":
		s.handleHistoryCommand(parts[1:])
	case "ssh":
		if len(parts) < 2 {
			s.emit([]byte("\r\nUsage: ssh [user@]hostname[:port] or ssh -p port [user@]hostname\r\n"))
			s.printPrompt()
			return
		}
		target, port := parseSSHArgs(parts[1:])
		if target == "" {
			s.emit([]byte("\r\nUsage: ssh [user@]hostname[:port] or ssh -p port [user@]hostname\r\n"))
			s.printPrompt()
			return
		}
		ctx, cancel := context.WithCancel(context.Background())
		s.setConnecting(true, cancel)
		go s.connectSSH(ctx, target, port)
	case "clear":
		s.renderedRow = 0
		s.emit([]byte("\x1b[2J\x1b[H" + localPrompt))
	default:
		s.emit(fmt.Appendf(nil, "\r\nUnknown command: %s\r\nType 'help' for available commands\r\n", parts[0]))
		s.printPrompt()
	}
}

func (s *Session) handleHistoryCommand(args []string) {
	if len(args) > 0 && (args[0] == "-c" || args[0] == "--clear") {
		s.history.Clear()
		s.cmdHistory = nil
		s.historyIdx = 0
		s.savedLine = ""
		if s.OnHistoryClear != nil {
			s.OnHistoryClear()
		}
		s.emit([]byte("\r\nHistory cleared.\r\n"))
		s.printPrompt()
		return
	}

	if len(s.cmdHistory) == 0 {
		s.emit([]byte("\r\n(no history)\r\n"))
		s.printPrompt()
		return
	}

	var buf bytes.Buffer
	buf.WriteString("\r\n")
	for idx, entry := range s.cmdHistory {
		fmt.Fprintf(&buf, "  %4d  %s\r\n", idx+1, entry)
	}
	s.emit(buf.Bytes())
	s.printPrompt()
}

func (s *Session) showHelp() {
	var buf bytes.Buffer
	buf.WriteString(helpText)

	if len(s.hosts) > 0 {
		buf.WriteString("Configured hosts from ~/.ssh/config:\r\n")
		names := make([]string, 0, len(s.hosts))
		for name := range s.hosts {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			h := s.hosts[name]
			fmt.Fprintf(&buf, "  %-15s %s@%s:%d\r\n", name, h.User, h.Hostname, h.Port)
		}
		buf.WriteString("\r\n")
	}

	buf.WriteString("Examples:\r\n")
	buf.WriteString("  ssh root@192.168.1.1\r\n")
	buf.WriteString("  ssh -p 2222 admin@server.com\r\n")
	buf.WriteString("  ssh admin@server.com:2222\r\n")
	buf.WriteString("  ssh myserver\r\n\r\n")
	s.emit(buf.Bytes())
	s.printPrompt()
}

// parseSSHArgs parses SSH arguments and returns target and port
// Supports: ssh user@host, ssh -p port user@host, ssh -pport user@host, ssh host, ssh -p port host
func parseSSHArgs(args []string) (target string, port int) {
	port = 0 // 0 means no port specified, will use default or from target
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "-p" && i+1 < len(args) {
			// -p with space: ssh -p 2222 host
			if p, err := fmt.Sscanf(args[i+1], "%d", &port); p != 1 || err != nil {
				port = 0
			}
			i++ // skip port value
		} else if strings.HasPrefix(arg, "-p") && len(arg) > 2 {
			// -p without space: ssh -p2222 host
			if p, err := fmt.Sscanf(arg[2:], "%d", &port); p != 1 || err != nil {
				port = 0
			}
		} else if !strings.HasPrefix(arg, "-") {
			target = arg
		}
	}
	return target, port
}

func (s *Session) connectSSH(parentCtx context.Context, target string, explicitPort int) {
	defer func() {
		s.setConnecting(false, nil)
	}()

	var sshUser, host string
	port := 22
	var identityFile string

	s.mu.Lock()
	hc, ok := s.hosts[target]
	s.mu.Unlock()

	if ok {
		sshUser = hc.User
		host = hc.Hostname
		port = hc.Port
		identityFile = hc.IdentityFile
		if sshUser == "" {
			sshUser = "root"
		}
		if port == 0 {
			port = 22
		}
		// -p parameter overrides config port
		if explicitPort > 0 {
			port = explicitPort
		}
		s.emit(fmt.Appendf(nil, "\r\nConnecting to %s (%s@%s:%d)...\r\n", target, sshUser, host, port))
	} else {
		if idx := strings.Index(target, "@"); idx > 0 {
			sshUser = target[:idx]
			host = target[idx+1:]
		} else {
			sshUser = "root"
			host = target
		}

		// Parse port from host:port format
		if idx := strings.Index(host, ":"); idx > 0 {
			if _, err := fmt.Sscanf(host[idx+1:], "%d", &port); err != nil {
				port = 22
			}
			host = host[:idx]
		}

		// -p parameter overrides host:port
		if explicitPort > 0 {
			port = explicitPort
		}

		s.emit(fmt.Appendf(nil, "\r\nConnecting to %s@%s:%d...\r\n", sshUser, host, port))
	}

	if parentCtx.Err() == context.Canceled {
		s.emit([]byte("\r\nConnection cancelled.\r\n"))
		s.printPrompt()
		return
	}

	// Check if host is blacklisted
	if s.isBlacklisted(host) {
		s.emit([]byte("Error: SSH to this address is not allowed (blacklisted)\r\n"))
		s.printPrompt()
		return
	}

	home, _ := os.UserHomeDir()
	keyFiles := []string{
		filepath.Join(home, ".ssh", "id_ed25519"),
		filepath.Join(home, ".ssh", "id_rsa"),
		filepath.Join(home, ".ssh", "id_ecdsa"),
	}
	if identityFile != "" {
		keyFiles = append([]string{identityFile}, keyFiles...)
	}

	var signers []ssh.Signer
	for _, keyFile := range keyFiles {
		if data, err := os.ReadFile(keyFile); err == nil {
			if signer, err := ssh.ParsePrivateKey(data); err == nil {
				signers = append(signers, signer)
			}
		}
	}

	s.mu.Lock()
	s.pendingSSHUser = sshUser
	s.pendingSSHHost = host
	s.pendingSSHPort = port
	s.pendingSigners = signers
	s.mu.Unlock()

	if len(signers) > 0 {
		s.emit([]byte("Trying SSH key authentication...\r\n"))
		s.tryConnectWithFallback(parentCtx, host, port, []ssh.AuthMethod{ssh.PublicKeys(signers...)}, true)
		return
	}

	s.promptPassword()
}

func (s *Session) promptPassword() {
	s.mu.Lock()
	s.awaitingPassword = true
	s.passwordBuf = nil
	s.renderedRow = 0
	s.mu.Unlock()
	s.emit([]byte("Password: "))
}

func (s *Session) connectWithPassword(password string) {
	ctx, cancel := context.WithCancel(context.Background())
	s.setConnecting(true, cancel)
	defer func() {
		cancel()
		s.setConnecting(false, nil)
	}()

	s.mu.Lock()
	host := s.pendingSSHHost
	port := s.pendingSSHPort
	s.mu.Unlock()

	s.tryConnectWithFallback(ctx, host, port, []ssh.AuthMethod{ssh.Password(password)}, false)
}

func (s *Session) tryConnectWithFallback(parentCtx context.Context, host string, port int, authMethods []ssh.AuthMethod, allowPasswordFallback bool) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, 10*time.Second)
	defer cancel()

	// Store cancel function for Ctrl+C
	s.setConnecting(true, cancel)
	defer func() {
		s.setConnecting(false, nil)
	}()

	s.mu.Lock()
	sshUser := s.pendingSSHUser
	s.mu.Unlock()

	config := &ssh.ClientConfig{
		User: sshUser,
		Auth: authMethods,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			return s.verifyHostKey(hostname, key)
		},
		Timeout: 0, // We use context for timeout
	}

	// Connect with context support
	addr := fmt.Sprintf("%s:%d", host, port)

	// Use net.DialContext for cancellable connection
	dialer := &net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		if ctx.Err() == context.Canceled || parentCtx.Err() == context.Canceled {
			s.emit([]byte("\r\nConnection cancelled.\r\n"))
			s.printPrompt()
			return
		}
		if allowPasswordFallback && strings.Contains(err.Error(), "unable to authenticate") {
			s.emit([]byte("SSH key authentication failed.\r\n"))
			s.promptPassword()
			return
		}
		s.emit(fmt.Appendf(nil, "\r\nConnection failed: %s\r\n", err))
		s.printPrompt()
		return
	}

	// Close connection if context is cancelled during SSH handshake
	stopClose := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	stopClose()
	if err != nil {
		if ctx.Err() == context.Canceled || parentCtx.Err() == context.Canceled {
			s.emit([]byte("\r\nConnection cancelled.\r\n"))
			s.printPrompt()
			return
		}
		if allowPasswordFallback && strings.Contains(err.Error(), "unable to authenticate") {
			s.emit([]byte("SSH key authentication failed.\r\n"))
			s.promptPassword()
			return
		}
		s.emit(fmt.Appendf(nil, "\r\nSSH handshake failed: %s\r\n", err))
		s.printPrompt()
		return
	}

	client := ssh.NewClient(sshConn, chans, reqs)

	// Create session
	session, err := client.NewSession()
	if err != nil {
		_ = client.Close()
		s.emit(fmt.Appendf(nil, "\r\nSession error: %s\r\n", err))
		s.printPrompt()
		return
	}

	stdin, _ := session.StdinPipe()
	stdout, _ := session.StdoutPipe()

	// Request PTY with current terminal size (h, w order!)
	s.mu.Lock()
	cols, rows := s.cols, s.rows
	s.mu.Unlock()

	log.Debugw("SSH PTY request", "cols", cols, "rows", rows)

	if err := session.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{}); err != nil {
		_ = client.Close()
		s.emit(fmt.Appendf(nil, "\r\nPTY request failed: %s\r\n", err))
		s.printPrompt()
		return
	}

	// Start shell
	if err := session.Shell(); err != nil {
		_ = client.Close()
		s.emit(fmt.Appendf(nil, "\r\nShell start failed: %s\r\n", err))
		s.printPrompt()
		return
	}

	s.mu.Lock()
	s.sshClient = client
	s.sshSess = session
	s.sshStdin = stdin
	s.sshStdout = stdout
	s.parser.Reset()
	s.mu.Unlock()

	s.emit([]byte("\r\nConnected!\r\n"))

	// Notify SSH connection
	if s.OnSSHConnect != nil {
		s.OnSSHConnect(host)
	}

	go s.sshOutputReader()
}

func (s *Session) sshOutputReader() {
	buf := make([]byte, 4096)
	for {
		select {
		case <-s.done:
			return
		default:
			s.mu.Lock()
			stdout := s.sshStdout
			s.mu.Unlock()
			if stdout == nil {
				return
			}
			n, err := stdout.Read(buf)
			if n > 0 {
				s.emit(buf[:n])
			}
			if err != nil {
				s.disconnectSSH()
				s.emit([]byte("\r\nSSH session closed.\r\n"))
				s.printPrompt()
				return
			}
		}
	}
}

func (s *Session) disconnectSSH() {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sshSess != nil {
		_ = s.sshSess.Close()
		s.sshSess = nil
	}
	if s.sshClient != nil {
		_ = s.sshClient.Close()
		s.sshClient = nil
	}
	s.sshStdin = nil
	s.sshStdout = nil
	s.parser.Reset()
	s.renderedRow = 0
}

func (s *Session) verifyHostKey(hostname string, key ssh.PublicKey) error {
	home, _ := os.UserHomeDir()
	knownHostsPath := filepath.Join(home, ".ssh", "known_hosts")

	fingerprint := ssh.FingerprintSHA256(key)

	// Show fingerprint for transparency (helps detect MITM)
	if s.showHostKeyDigest {
		s.emit(fmt.Appendf(nil, "\r\nHost key: %s %s\r\n", key.Type(), fingerprint))
	}

	// Check if known_hosts exists
	if _, err := os.Stat(knownHostsPath); os.IsNotExist(err) {
		if s.strictHostKey {
			s.emit([]byte("Error: Unknown host key and strict mode enabled.\r\nAdd the host to ~/.ssh/known_hosts manually or disable strict mode.\r\n"))
			return fmt.Errorf("unknown host key (strict mode)")
		}
		s.emit(fmt.Appendf(nil, "New host for %s - auto-accepting\r\n", hostname))
		return s.addHostKey(hostname, key, knownHostsPath)
	}

	// Read and check known_hosts
	data, err := os.ReadFile(knownHostsPath)
	if err != nil {
		if s.strictHostKey {
			s.emit([]byte("Error: Cannot read known_hosts and strict mode enabled.\r\n"))
			return fmt.Errorf("cannot read known_hosts (strict mode)")
		}
		return s.addHostKey(hostname, key, knownHostsPath)
	}

	keyBytes := key.Marshal()
	keyStr := base64.StdEncoding.EncodeToString(keyBytes)

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) >= 3 {
			hosts := strings.Split(parts[0], ",")
			for _, h := range hosts {
				if h == hostname {
					if parts[2] == keyStr {
						return nil // Key matches
					}
					// Key mismatch - potential MITM attack
					s.emit([]byte("\r\n\x1b[31mWARNING: HOST KEY MISMATCH!\x1b[0m\r\nThis could indicate a man-in-the-middle attack.\r\nRemove the old key from ~/.ssh/known_hosts if this is expected.\r\n"))
					return fmt.Errorf("host key mismatch for %s", hostname)
				}
			}
		}
	}

	// Key not found
	if s.strictHostKey {
		s.emit(fmt.Appendf(nil, "Error: Unknown host key for %s (strict mode)\r\nAdd to known_hosts manually or connect without strict mode.\r\n", hostname))
		return fmt.Errorf("unknown host key (strict mode)")
	}

	// Auto-accept new key (default behavior for compatibility)
	s.emit(fmt.Appendf(nil, "New host key for %s\r\nAccepting and adding to known_hosts...\r\n", hostname))
	return s.addHostKey(hostname, key, knownHostsPath)
}

func (s *Session) addHostKey(hostname string, key ssh.PublicKey, knownHostsPath string) error {
	sshDir := filepath.Dir(knownHostsPath)
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return err
	}

	f, err := os.OpenFile(knownHostsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		_ = f.Close()
	}()

	keyType := key.Type()
	keyBytes := key.Marshal()
	line := fmt.Sprintf("%s %s %s", hostname, keyType, base64.StdEncoding.EncodeToString(keyBytes))
	_, err = fmt.Fprintln(f, line)
	return err
}

func (s *Session) printPrompt() {
	s.renderedRow = 0
	s.emit([]byte("\r\n" + localPrompt))
}

func (s *Session) Read(buf []byte) (int, error) {
	if len(s.readPending) > 0 {
		n := copy(buf, s.readPending)
		s.readPending = s.readPending[n:]
		return n, nil
	}

	// Prefer draining already-buffered output before reporting EOF on closed session.
	select {
	case data := <-s.outputChan:
		n := copy(buf, data)
		if n < len(data) {
			s.readPending = append(s.readPending[:0], data[n:]...)
		}
		return n, nil
	default:
	}

	select {
	case data := <-s.outputChan:
		n := copy(buf, data)
		if n < len(data) {
			s.readPending = append(s.readPending[:0], data[n:]...)
		}
		return n, nil
	case <-s.done:
		return 0, io.EOF
	}
}

func (s *Session) Resize(cols, rows int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cols <= 0 {
		cols = 80
	}
	if rows <= 0 {
		rows = 24
	}

	colsChanged := s.cols != cols
	s.cols = cols
	s.rows = rows

	if s.sshSess != nil {
		// WindowChange takes (h, w) = (rows, cols)
		return s.sshSess.WindowChange(rows, cols)
	}

	// Reflow active local editor line cleanly when terminal width changes.
	if colsChanged && s.sshClient == nil && !s.isConnecting() && !s.awaitingPassword && (len(s.line) > 0 || s.searchMode) {
		var prompt string
		var content []rune
		var cursorIdx int
		if s.searchMode {
			prompt, content, cursorIdx = s.searchDisplayState()
		} else {
			prompt, content, cursorIdx = localPrompt, s.line, s.cursor
		}
		if cursorIdx > len(content) {
			cursorIdx = len(content)
		}
		curRow, _, curPending := cursorPosAfterText(prompt+string(content[:cursorIdx]), cols)
		if curPending && cursorIdx < len(content) {
			curRow++
		}
		s.renderedRow = curRow
		s.redraw()
	}

	return nil
}

func (s *Session) Close() error {
	s.connectCancelMu.Lock()
	if s.cancelConnect != nil {
		s.cancelConnect()
		s.cancelConnect = nil
	}
	s.connectCancelMu.Unlock()

	s.closeDone()
	s.disconnectSSH()
	return nil
}

func (s *Session) Done() <-chan struct{} {
	return s.done
}
