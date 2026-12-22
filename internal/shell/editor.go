package shell

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	localPrompt = "$ "
	maxUndoSize = 50
)

type keyType int

const (
	keyNone keyType = iota
	keyRune
	keyEnter
	keyBackspace
	keyDelete
	keyTab
	keyEscape
	keyUp
	keyDown
	keyRight
	keyLeft
	keyHome
	keyEnd
	keyWordLeft
	keyWordRight
	keyWordBackspace
	keyWordDelete
	keyCtrlA
	keyCtrlB
	keyCtrlC
	keyCtrlD
	keyCtrlE
	keyCtrlF
	keyCtrlG
	keyCtrlK
	keyCtrlL
	keyCtrlN
	keyCtrlP
	keyCtrlR
	keyCtrlS
	keyCtrlT
	keyCtrlU
	keyCtrlW
	keyCtrlY
	keyCtrlUndo
)

type inputEvent struct {
	kind keyType
	r    rune
}

type editSnapshot struct {
	line   []rune
	cursor int
}

// inputParser parses raw terminal byte streams into structured key events,
// preserving incomplete UTF-8 or CSI/SS3 escape sequences across frames.
type inputParser struct {
	pending   []byte
	lastWasCR bool
	inPaste   bool
}

func (p *inputParser) Reset() {
	p.pending = p.pending[:0]
	p.lastWasCR = false
	p.inPaste = false
}

func (p *inputParser) Feed(data []byte) []inputEvent {
	var buf []byte
	if len(p.pending) > 0 {
		buf = make([]byte, 0, len(p.pending)+len(data))
		buf = append(buf, p.pending...)
		buf = append(buf, data...)
		p.pending = p.pending[:0]
	} else {
		buf = data
	}

	var events []inputEvent
	i := 0
	for i < len(buf) {
		b := buf[i]

		// Handle CRLF as a single Enter.
		if b == '\n' {
			if p.lastWasCR {
				p.lastWasCR = false
				i++
				continue
			}
			events = append(events, inputEvent{kind: keyEnter})
			i++
			continue
		}
		p.lastWasCR = false

		if b == '\r' {
			p.lastWasCR = true
			events = append(events, inputEvent{kind: keyEnter})
			i++
			continue
		}

		// Escape sequences
		if b == 0x1b {
			ev, consumed, incomplete := p.parseEscape(buf[i:])
			if incomplete {
				if len(buf)-i <= 64 {
					p.pending = append(p.pending[:0], buf[i:]...)
				}
				break
			}
			if ev.kind != keyNone {
				events = append(events, ev)
			}
			i += consumed
			continue
		}

		// During bracketed paste, allow only printable characters and newlines.
		if p.inPaste {
			if b < 0x20 || b == 0x7f {
				if b == '\t' {
					events = append(events, inputEvent{kind: keyRune, r: ' '})
				}
				i++
				continue
			}
		}

		// Control characters
		if b < 0x20 || b == 0x7f {
			if ev := controlKeyEvent(b); ev.kind != keyNone {
				events = append(events, ev)
			}
			i++
			continue
		}

		// Printable ASCII
		if b < 0x80 {
			events = append(events, inputEvent{kind: keyRune, r: rune(b)})
			i++
			continue
		}

		// UTF-8 multi-byte rune
		if !utf8.FullRune(buf[i:]) {
			// Save incomplete trailing UTF-8 bytes if valid prefix; discard corrupt byte.
			if len(buf)-i < utf8.UTFMax && isPossibleUTF8Prefix(buf[i:]) {
				p.pending = append(p.pending[:0], buf[i:]...)
				break
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(buf[i:])
		if r != utf8.RuneError || size > 1 {
			events = append(events, inputEvent{kind: keyRune, r: r})
		}
		i += size
	}

	return events
}

func isPossibleUTF8Prefix(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	first := b[0]
	var expected int
	switch {
	case first&0xE0 == 0xC0:
		expected = 2
	case first&0xF0 == 0xE0:
		expected = 3
	case first&0xF8 == 0xF0:
		expected = 4
	default:
		return false
	}
	if len(b) >= expected {
		return false
	}
	for _, cont := range b[1:] {
		if cont&0xC0 != 0x80 {
			return false
		}
	}
	return true
}

func (p *inputParser) parseEscape(buf []byte) (inputEvent, int, bool) {
	// Lone ESC at end of frame: treat immediately as Escape key.
	if len(buf) == 1 {
		return inputEvent{kind: keyEscape}, 1, false
	}

	next := buf[1]
	switch next {
	case '[': // CSI sequence: ESC [ <params> <intermediate> <final>
		j := 2
		for j < len(buf) {
			c := buf[j]
			if c >= 0x40 && c <= 0x7E {
				params := string(buf[2:j])
				ev := p.matchCSI(params, c)
				return ev, j + 1, false
			}
			if (c >= 0x30 && c <= 0x3F) || (c >= 0x20 && c <= 0x2F) {
				j++
				continue
			}
			// Malformed CSI sequence: discard up to current byte.
			return inputEvent{kind: keyNone}, j, false
		}
		// Incomplete CSI sequence; buffer if short.
		if len(buf) > 32 {
			return inputEvent{kind: keyNone}, len(buf), false
		}
		return inputEvent{kind: keyNone}, 0, true

	case 'O': // SS3 sequence: ESC O <final>
		if len(buf) < 3 {
			return inputEvent{kind: keyNone}, 0, true
		}
		switch buf[2] {
		case 'A':
			return inputEvent{kind: keyUp}, 3, false
		case 'B':
			return inputEvent{kind: keyDown}, 3, false
		case 'C':
			return inputEvent{kind: keyRight}, 3, false
		case 'D':
			return inputEvent{kind: keyLeft}, 3, false
		case 'H':
			return inputEvent{kind: keyHome}, 3, false
		case 'F':
			return inputEvent{kind: keyEnd}, 3, false
		default:
			return inputEvent{kind: keyNone}, 3, false
		}

	case ']': // OSC sequence: ESC ] ... (BEL | ESC \)
		for j := 2; j < len(buf); j++ {
			if buf[j] == 0x07 {
				return inputEvent{kind: keyNone}, j + 1, false
			}
			if buf[j] == 0x1b && j+1 < len(buf) && buf[j+1] == '\\' {
				return inputEvent{kind: keyNone}, j + 2, false
			}
		}
		if len(buf) > 64 {
			return inputEvent{kind: keyNone}, len(buf), false
		}
		return inputEvent{kind: keyNone}, 0, true

	case 0x7f, 0x08:
		return inputEvent{kind: keyWordBackspace}, 2, false
	case 'b', 'B':
		return inputEvent{kind: keyWordLeft}, 2, false
	case 'f', 'F':
		return inputEvent{kind: keyWordRight}, 2, false
	case 'd', 'D':
		return inputEvent{kind: keyWordDelete}, 2, false
	case 0x1b:
		return inputEvent{kind: keyEscape}, 1, false
	default:
		// Ignore unrecognized Alt+<key> cleanly.
		return inputEvent{kind: keyNone}, 2, false
	}
}

func (p *inputParser) matchCSI(params string, final byte) inputEvent {
	switch final {
	case 'A':
		return inputEvent{kind: keyUp}
	case 'B':
		return inputEvent{kind: keyDown}
	case 'C':
		if isWordModifier(params) {
			return inputEvent{kind: keyWordRight}
		}
		return inputEvent{kind: keyRight}
	case 'D':
		if isWordModifier(params) {
			return inputEvent{kind: keyWordLeft}
		}
		return inputEvent{kind: keyLeft}
	case 'H':
		return inputEvent{kind: keyHome}
	case 'F':
		return inputEvent{kind: keyEnd}
	case '~':
		switch params {
		case "1", "7":
			return inputEvent{kind: keyHome}
		case "4", "8":
			return inputEvent{kind: keyEnd}
		case "3":
			return inputEvent{kind: keyDelete}
		case "200":
			p.inPaste = true
			return inputEvent{kind: keyNone}
		case "201":
			p.inPaste = false
			return inputEvent{kind: keyNone}
		}
	}
	return inputEvent{kind: keyNone}
}

func isWordModifier(params string) bool {
	return params == "1;5" || params == "5" || params == "1;3" || params == "3"
}

func controlKeyEvent(b byte) inputEvent {
	switch b {
	case 0x01:
		return inputEvent{kind: keyCtrlA}
	case 0x02:
		return inputEvent{kind: keyCtrlB}
	case 0x03:
		return inputEvent{kind: keyCtrlC}
	case 0x04:
		return inputEvent{kind: keyCtrlD}
	case 0x05:
		return inputEvent{kind: keyCtrlE}
	case 0x06:
		return inputEvent{kind: keyCtrlF}
	case 0x07:
		return inputEvent{kind: keyCtrlG}
	case 0x08, 0x7f:
		return inputEvent{kind: keyBackspace}
	case 0x09:
		return inputEvent{kind: keyTab}
	case 0x0b:
		return inputEvent{kind: keyCtrlK}
	case 0x0c:
		return inputEvent{kind: keyCtrlL}
	case 0x0e:
		return inputEvent{kind: keyCtrlN}
	case 0x10:
		return inputEvent{kind: keyCtrlP}
	case 0x12:
		return inputEvent{kind: keyCtrlR}
	case 0x13:
		return inputEvent{kind: keyCtrlS}
	case 0x14:
		return inputEvent{kind: keyCtrlT}
	case 0x15:
		return inputEvent{kind: keyCtrlU}
	case 0x17:
		return inputEvent{kind: keyCtrlW}
	case 0x19:
		return inputEvent{kind: keyCtrlY}
	case 0x1f:
		return inputEvent{kind: keyCtrlUndo}
	default:
		return inputEvent{kind: keyNone}
	}
}

// runeWidth returns the terminal cell width (0, 1, or 2) for a Unicode rune.
func runeWidth(r rune) int {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

func isWideRune(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) ||
		r == 0x2329 || r == 0x232A ||
		(r >= 0x2E80 && r <= 0x303E) ||
		(r >= 0x3040 && r <= 0xA4CF) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x20000 && r <= 0x3FFFD)
}

// cursorPosAfterText computes the terminal (row, col, pendingWrap) after writing text
// starting at row 0, col 0 in a terminal of the given column width.
func cursorPosAfterText(text string, cols int) (row, col int, pendingWrap bool) {
	if cols <= 0 {
		cols = 80
	}
	for _, r := range text {
		w := runeWidth(r)
		if w == 0 {
			continue
		}
		if pendingWrap {
			row++
			col = 0
			pendingWrap = false
		}
		if col+w > cols && col > 0 {
			row++
			col = 0
		}
		col += w
		if col >= cols {
			col = cols - 1
			pendingWrap = true
		}
	}
	return row, col, pendingWrap
}

func (s *Session) effectiveCols() int {
	if s.cols <= 0 {
		return 80
	}
	return s.cols
}

// renderCurrentLine builds an atomic ANSI redraw sequence for the current prompt and line.
func (s *Session) renderCurrentLine() []byte {
	if s.searchMode {
		prompt, content, cursorIdx := s.searchDisplayState()
		return s.renderLine(prompt, content, cursorIdx)
	}
	return s.renderLine(localPrompt, s.line, s.cursor)
}

func (s *Session) renderLine(prompt string, content []rune, cursorIdx int) []byte {
	cols := s.effectiveCols()
	if cursorIdx < 0 {
		cursorIdx = 0
	}
	if cursorIdx > len(content) {
		cursorIdx = len(content)
	}

	var buf bytes.Buffer
	if s.renderedRow > 0 {
		fmt.Fprintf(&buf, "\x1b[%dA", s.renderedRow)
	}
	buf.WriteString("\r\x1b[J")
	buf.WriteString(prompt)
	contentStr := string(content)
	buf.WriteString(contentStr)

	endRow, _, _ := cursorPosAfterText(prompt+contentStr, cols)
	if cursorIdx == len(content) {
		s.renderedRow = endRow
		return buf.Bytes()
	}

	curRow, curCol, curPending := cursorPosAfterText(prompt+string(content[:cursorIdx]), cols)
	if curPending {
		curRow++
		curCol = 0
	}
	if endRow > curRow {
		fmt.Fprintf(&buf, "\x1b[%dA", endRow-curRow)
	}
	buf.WriteByte('\r')
	if curCol > 0 {
		fmt.Fprintf(&buf, "\x1b[%dC", curCol)
	}
	s.renderedRow = curRow
	return buf.Bytes()
}

func (s *Session) redraw() {
	s.emit(s.renderCurrentLine())
}

// --- Undo & Kill-ring helpers ---

func (s *Session) pushUndo() {
	cp := make([]rune, len(s.line))
	copy(cp, s.line)
	if len(s.undoStack) > 0 {
		top := s.undoStack[len(s.undoStack)-1]
		if len(top.line) == len(cp) && top.cursor == s.cursor && string(top.line) == string(cp) {
			return
		}
	}
	s.undoStack = append(s.undoStack, editSnapshot{line: cp, cursor: s.cursor})
	if len(s.undoStack) > maxUndoSize {
		s.undoStack = s.undoStack[len(s.undoStack)-maxUndoSize:]
	}
}

func (s *Session) undoEdit() {
	if len(s.undoStack) == 0 {
		return
	}
	snap := s.undoStack[len(s.undoStack)-1]
	s.undoStack = s.undoStack[:len(s.undoStack)-1]
	s.line = snap.line
	s.cursor = snap.cursor
	s.lastWasKill = false
	s.redraw()
}

func (s *Session) recordKill(killed []rune, prepend bool) {
	if len(killed) == 0 {
		return
	}
	cp := make([]rune, len(killed))
	copy(cp, killed)
	if s.lastWasKill && len(s.killBuf) > 0 {
		if prepend {
			s.killBuf = append(cp, s.killBuf...)
		} else {
			s.killBuf = append(s.killBuf, cp...)
		}
	} else {
		s.killBuf = cp
	}
	s.lastWasKill = true
}

// --- Line Editing Operations ---

func (s *Session) insertRune(r rune) {
	s.pushUndo()
	s.lastWasKill = false
	s.tabPressed = false

	if s.cursor == len(s.line) {
		s.line = append(s.line, r)
		s.cursor++
	} else {
		s.line = append(s.line, 0)
		copy(s.line[s.cursor+1:], s.line[s.cursor:])
		s.line[s.cursor] = r
		s.cursor++
	}
	s.redraw()
}

func (s *Session) deleteBackward() {
	if s.cursor == 0 || len(s.line) == 0 {
		return
	}
	s.pushUndo()
	s.lastWasKill = false
	s.tabPressed = false

	copy(s.line[s.cursor-1:], s.line[s.cursor:])
	s.line = s.line[:len(s.line)-1]
	s.cursor--
	s.redraw()
}

func (s *Session) deleteForward() {
	if s.cursor >= len(s.line) {
		return
	}
	s.pushUndo()
	s.lastWasKill = false
	s.tabPressed = false

	copy(s.line[s.cursor:], s.line[s.cursor+1:])
	s.line = s.line[:len(s.line)-1]
	s.redraw()
}

func (s *Session) moveCursor(newPos int) {
	if newPos < 0 {
		newPos = 0
	}
	if newPos > len(s.line) {
		newPos = len(s.line)
	}
	s.lastWasKill = false
	s.tabPressed = false
	if newPos == s.cursor {
		return
	}
	s.cursor = newPos
	s.redraw()
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_'
}

func (s *Session) moveWordLeft() {
	pos := s.cursor
	for pos > 0 && !isWordRune(s.line[pos-1]) {
		pos--
	}
	for pos > 0 && isWordRune(s.line[pos-1]) {
		pos--
	}
	s.moveCursor(pos)
}

func (s *Session) moveWordRight() {
	pos := s.cursor
	for pos < len(s.line) && !isWordRune(s.line[pos]) {
		pos++
	}
	for pos < len(s.line) && isWordRune(s.line[pos]) {
		pos++
	}
	s.moveCursor(pos)
}

// killWordBackward implements Ctrl+W (unix-word-rubout: whitespace-delimited).
func (s *Session) killWordBackward() {
	if s.cursor == 0 {
		return
	}
	start := s.cursor
	for start > 0 && unicode.IsSpace(s.line[start-1]) {
		start--
	}
	for start > 0 && !unicode.IsSpace(s.line[start-1]) {
		start--
	}
	s.killRange(start, s.cursor, true)
}

// killAlnumWordBackward implements Alt+Backspace (alphanumeric word boundary).
func (s *Session) killAlnumWordBackward() {
	if s.cursor == 0 {
		return
	}
	start := s.cursor
	for start > 0 && !isWordRune(s.line[start-1]) {
		start--
	}
	for start > 0 && isWordRune(s.line[start-1]) {
		start--
	}
	s.killRange(start, s.cursor, true)
}

// killWordForward implements Alt+D.
func (s *Session) killWordForward() {
	if s.cursor >= len(s.line) {
		return
	}
	end := s.cursor
	for end < len(s.line) && !isWordRune(s.line[end]) {
		end++
	}
	for end < len(s.line) && isWordRune(s.line[end]) {
		end++
	}
	s.killRange(s.cursor, end, false)
}

// killToStart implements Ctrl+U.
func (s *Session) killToStart() {
	if s.cursor == 0 {
		return
	}
	s.killRange(0, s.cursor, true)
}

// killToEnd implements Ctrl+K.
func (s *Session) killToEnd() {
	if s.cursor >= len(s.line) {
		return
	}
	s.killRange(s.cursor, len(s.line), false)
}

func (s *Session) killRange(start, end int, prepend bool) {
	if start >= end || start < 0 || end > len(s.line) {
		return
	}
	s.pushUndo()
	s.tabPressed = false
	killed := append([]rune(nil), s.line[start:end]...)
	s.recordKill(killed, prepend)

	s.line = append(s.line[:start], s.line[end:]...)
	s.cursor = start
	s.redraw()
}

// yank implements Ctrl+Y (insert last killed text at cursor).
func (s *Session) yank() {
	if len(s.killBuf) == 0 {
		return
	}
	s.pushUndo()
	s.lastWasKill = false
	s.tabPressed = false

	yanked := s.killBuf
	newLine := make([]rune, 0, len(s.line)+len(yanked))
	newLine = append(newLine, s.line[:s.cursor]...)
	newLine = append(newLine, yanked...)
	newLine = append(newLine, s.line[s.cursor:]...)
	s.line = newLine
	s.cursor += len(yanked)
	s.redraw()
}

// transposeChars implements Ctrl+T.
func (s *Session) transposeChars() {
	if len(s.line) < 2 || s.cursor == 0 {
		return
	}
	s.pushUndo()
	s.lastWasKill = false
	s.tabPressed = false

	pos := s.cursor
	if pos == len(s.line) {
		pos--
	}
	s.line[pos-1], s.line[pos] = s.line[pos], s.line[pos-1]
	if s.cursor < len(s.line) {
		s.cursor++
	}
	s.redraw()
}

// clearScreenAndRedraw implements Ctrl+L.
func (s *Session) clearScreenAndRedraw() {
	s.lastWasKill = false
	s.tabPressed = false
	s.renderedRow = 0
	var buf bytes.Buffer
	buf.WriteString("\x1b[2J\x1b[H")
	buf.Write(s.renderCurrentLine())
	s.emit(buf.Bytes())
}

// --- History Navigation ---

func (s *Session) syncHistoryFromStore() {
	if s.historyStore == nil {
		return
	}
	s.cmdHistory = s.historyStore.Snapshot()
	s.historyIdx = len(s.cmdHistory)
}

func (s *Session) navigateHistory(direction int) {
	s.lastWasKill = false
	s.tabPressed = false

	if len(s.cmdHistory) == 0 {
		return
	}

	// Clamp historyIdx defensively in case history length changed.
	if s.historyIdx < 0 {
		s.historyIdx = 0
	} else if s.historyIdx > len(s.cmdHistory) {
		s.historyIdx = len(s.cmdHistory)
	}

	// Save current draft before moving away from the bottom slot.
	if s.historyIdx == len(s.cmdHistory) && direction < 0 {
		s.savedLine = string(s.line)
	}

	newIdx := s.historyIdx + direction
	if newIdx < 0 {
		newIdx = 0
	} else if newIdx > len(s.cmdHistory) {
		newIdx = len(s.cmdHistory)
	}
	if newIdx == s.historyIdx {
		return
	}

	s.pushUndo()
	s.historyIdx = newIdx

	var nextText string
	if newIdx == len(s.cmdHistory) {
		nextText = s.savedLine
	} else {
		nextText = s.cmdHistory[newIdx]
	}

	s.line = []rune(nextText)
	s.cursor = len(s.line)
	s.redraw()
}

// --- Reverse Incremental History Search (Ctrl+R / Ctrl+S) ---

func (s *Session) startReverseSearch() {
	s.lastWasKill = false
	s.tabPressed = false

	if !s.searchMode {
		s.searchMode = true
		s.searchQuery = nil
		s.searchOrigLine = append([]rune(nil), s.line...)
		s.searchOrigCursor = s.cursor
		s.searchIdx = len(s.cmdHistory) - 1
		s.searchFailed = false
		if s.searchIdx >= 0 {
			s.searchMatch = s.cmdHistory[s.searchIdx]
		} else {
			s.searchMatch = ""
		}
		s.redraw()
		return
	}

	// Already in search mode: find next older match.
	s.findHistoryMatch(s.searchIdx-1, -1)
	s.redraw()
}

func (s *Session) searchForward() {
	if !s.searchMode {
		return
	}
	start := s.searchIdx + 1
	if s.searchIdx < 0 {
		start = 0
	}
	s.findHistoryMatch(start, 1)
	s.redraw()
}

func (s *Session) findHistoryMatch(startIdx, step int) {
	if len(s.cmdHistory) == 0 {
		s.searchIdx = -1
		s.searchFailed = len(s.searchQuery) > 0
		s.searchMatch = ""
		return
	}

	if startIdx >= len(s.cmdHistory) {
		startIdx = len(s.cmdHistory) - 1
	}
	if startIdx < 0 {
		s.searchFailed = true
		return
	}

	queryLower := strings.ToLower(string(s.searchQuery))
	for idx := startIdx; idx >= 0 && idx < len(s.cmdHistory); idx += step {
		if queryLower == "" || strings.Contains(strings.ToLower(s.cmdHistory[idx]), queryLower) {
			s.searchIdx = idx
			s.searchMatch = s.cmdHistory[idx]
			s.searchFailed = false
			return
		}
	}

	s.searchFailed = true
}

func (s *Session) searchDisplayState() (prompt string, content []rune, cursorIdx int) {
	if s.searchFailed {
		prompt = fmt.Sprintf("(failed reverse-i-search)`%s': ", string(s.searchQuery))
	} else {
		prompt = fmt.Sprintf("(reverse-i-search)`%s': ", string(s.searchQuery))
	}
	content = []rune(s.searchMatch)
	cursorIdx = len(content)
	if len(s.searchQuery) > 0 && len(content) > 0 {
		matchLower := strings.ToLower(s.searchMatch)
		queryLower := strings.ToLower(string(s.searchQuery))
		if byteIdx := strings.Index(matchLower, queryLower); byteIdx >= 0 {
			cursorIdx = utf8.RuneCountInString(matchLower[:byteIdx])
		}
	}
	return prompt, content, cursorIdx
}

func (s *Session) exitSearchAndAccept(moveCursorToEnd bool) {
	s.searchMode = false
	if s.searchIdx >= 0 && s.searchIdx < len(s.cmdHistory) {
		s.line = []rune(s.cmdHistory[s.searchIdx])
		s.historyIdx = s.searchIdx
		if moveCursorToEnd {
			s.cursor = len(s.line)
		} else {
			// Place cursor at match position if found.
			s.cursor = len(s.line)
			if len(s.searchQuery) > 0 {
				matchLower := strings.ToLower(s.cmdHistory[s.searchIdx])
				queryLower := strings.ToLower(string(s.searchQuery))
				if byteIdx := strings.Index(matchLower, queryLower); byteIdx >= 0 {
					s.cursor = utf8.RuneCountInString(matchLower[:byteIdx])
				}
			}
		}
	} else {
		s.line = append([]rune(nil), s.searchOrigLine...)
		s.cursor = s.searchOrigCursor
	}
	s.searchQuery = nil
	s.searchMatch = ""
	s.searchFailed = false
}

func (s *Session) cancelSearchRestore() {
	s.searchMode = false
	s.line = append([]rune(nil), s.searchOrigLine...)
	s.cursor = s.searchOrigCursor
	s.searchQuery = nil
	s.searchMatch = ""
	s.searchFailed = false
	s.redraw()
}

func (s *Session) handleSearchEvent(ev inputEvent) {
	switch ev.kind {
	case keyCtrlR:
		s.startReverseSearch()
	case keyCtrlS:
		s.searchForward()
	case keyCtrlG:
		s.cancelSearchRestore()
	case keyCtrlC:
		s.searchMode = false
		s.searchQuery = nil
		s.searchMatch = ""
		s.searchFailed = false
		s.handleInterrupt()
	case keyCtrlL:
		s.clearScreenAndRedraw()
	case keyBackspace:
		if len(s.searchQuery) > 0 {
			s.searchQuery = s.searchQuery[:len(s.searchQuery)-1]
			s.searchFailed = false
			s.findHistoryMatch(len(s.cmdHistory)-1, -1)
			s.redraw()
		}
	case keyRune:
		s.searchQuery = append(s.searchQuery, ev.r)
		start := s.searchIdx
		if start < 0 || s.searchFailed {
			start = len(s.cmdHistory) - 1
		}
		s.findHistoryMatch(start, -1)
		s.redraw()
	case keyEscape:
		s.exitSearchAndAccept(true)
		s.redraw()
	case keyEnter:
		if s.searchIdx >= 0 && s.searchIdx < len(s.cmdHistory) {
			s.exitSearchAndAccept(true)
			s.redraw()
			s.submitLine()
		} else {
			s.searchMode = false
			s.searchQuery = nil
			s.searchMatch = ""
			s.searchFailed = false
			s.line = nil
			s.cursor = 0
			s.redraw()
			s.submitLine()
		}
	default:
		// Accept matched command into edit buffer, then dispatch the key normally.
		s.exitSearchAndAccept(true)
		s.redraw()
		s.handleNormalEvent(ev)
	}
}

// --- Tab Completion ---

var builtinCommands = []string{"clear", "exit", "help", "history", "ssh"}

func (s *Session) handleTabComplete() {
	s.lastWasKill = false
	if s.cursor != len(s.line) {
		return
	}

	prefix := string(s.line)
	var candidates []string
	var tokenStart int
	var appendSpaceOnExact bool

	if !strings.Contains(prefix, " ") {
		tokenStart = 0
		for _, cmd := range builtinCommands {
			if strings.HasPrefix(cmd, prefix) {
				candidates = append(candidates, cmd)
			}
		}
		appendSpaceOnExact = true
	} else if strings.HasPrefix(prefix, "ssh ") {
		lastSpace := strings.LastIndexByte(prefix, ' ')
		tokenStart = lastSpace + 1
		hostPrefix := prefix[tokenStart:]
		seen := make(map[string]struct{})
		for name := range s.hosts {
			if strings.HasPrefix(name, hostPrefix) {
				seen[name] = struct{}{}
			}
		}
		for _, h := range s.cmdHistory {
			fields := strings.Fields(h)
			if len(fields) >= 2 && fields[0] == "ssh" {
				target, _ := parseSSHArgs(fields[1:])
				if target != "" && strings.HasPrefix(target, hostPrefix) {
					seen[target] = struct{}{}
				}
			}
		}
		for name := range seen {
			candidates = append(candidates, name)
		}
		sort.Strings(candidates)
	}

	if len(candidates) == 0 {
		s.tabPressed = false
		return
	}

	if len(candidates) == 1 {
		s.pushUndo()
		completion := candidates[0]
		if appendSpaceOnExact && completion == "ssh" {
			completion += " "
		}
		newStr := prefix[:tokenStart] + completion
		s.line = []rune(newStr)
		s.cursor = len(s.line)
		s.tabPressed = false
		s.redraw()
		return
	}

	lcp := longestCommonPrefix(candidates)
	currentToken := prefix[tokenStart:]
	if len(lcp) > len(currentToken) {
		s.pushUndo()
		newStr := prefix[:tokenStart] + lcp
		s.line = []rune(newStr)
		s.cursor = len(s.line)
		s.tabPressed = false
		s.redraw()
		return
	}

	// Second Tab: display available candidates cleanly and redraw prompt.
	if s.tabPressed {
		s.tabPressed = false
		var buf bytes.Buffer
		buf.WriteString("\r\n")
		buf.WriteString(strings.Join(candidates, "  "))
		buf.WriteString("\r\n")
		s.renderedRow = 0
		buf.Write(s.renderCurrentLine())
		s.emit(buf.Bytes())
		return
	}

	s.tabPressed = true
}

func longestCommonPrefix(items []string) string {
	if len(items) == 0 {
		return ""
	}
	prefix := items[0]
	for _, item := range items[1:] {
		for !strings.HasPrefix(item, prefix) {
			if len(prefix) == 0 {
				return ""
			}
			_, size := utf8.DecodeLastRuneInString(prefix)
			prefix = prefix[:len(prefix)-size]
		}
	}
	return prefix
}

// --- Interrupt & Line Submission ---

func (s *Session) handleInterrupt() {
	s.lastWasKill = false
	s.tabPressed = false

	var buf bytes.Buffer
	if s.cursor < len(s.line) {
		buf.Write(s.renderLine(localPrompt, s.line, len(s.line)))
	}
	buf.WriteString("^C\r\n")
	buf.WriteString(localPrompt)

	s.line = nil
	s.cursor = 0
	s.renderedRow = 0
	s.savedLine = ""
	s.historyIdx = len(s.cmdHistory)
	s.undoStack = nil
	s.emit(buf.Bytes())
}

func (s *Session) submitLine() {
	s.lastWasKill = false
	s.tabPressed = false

	rawLine := string(s.line)
	if s.cursor < len(s.line) {
		// Move cursor to visual end before outputting newline so wrapped rows aren't overwritten.
		s.emit(s.renderLine(localPrompt, s.line, len(s.line)))
	}

	s.line = nil
	s.cursor = 0
	s.renderedRow = 0
	s.savedLine = ""
	s.undoStack = nil

	cmd := strings.TrimSpace(rawLine)
	if cmd == "" {
		s.historyIdx = len(s.cmdHistory)
		s.printPrompt()
		return
	}

	// Persist and update local history BEFORE resetting historyIdx to len(cmdHistory).
	if s.historyStore != nil {
		if s.historyStore.Add(rawLine) {
			s.cmdHistory = s.historyStore.Snapshot()
		}
	} else if !IsSensitiveCommand(rawLine) {
		filtered := s.cmdHistory[:0]
		for _, existing := range s.cmdHistory {
			if existing != cmd {
				filtered = append(filtered, existing)
			}
		}
		s.cmdHistory = append(filtered, cmd)
	}
	s.historyIdx = len(s.cmdHistory)

	s.dispatchCommand(cmd)
}

func (s *Session) handleNormalEvent(ev inputEvent) {
	switch ev.kind {
	case keyEnter:
		s.submitLine()
	case keyBackspace:
		s.deleteBackward()
	case keyDelete:
		s.deleteForward()
	case keyTab:
		s.handleTabComplete()
	case keyUp, keyCtrlP:
		s.navigateHistory(-1)
	case keyDown, keyCtrlN:
		s.navigateHistory(1)
	case keyLeft, keyCtrlB:
		s.moveCursor(s.cursor - 1)
	case keyRight, keyCtrlF:
		s.moveCursor(s.cursor + 1)
	case keyHome, keyCtrlA:
		s.moveCursor(0)
	case keyEnd, keyCtrlE:
		s.moveCursor(len(s.line))
	case keyWordLeft:
		s.moveWordLeft()
	case keyWordRight:
		s.moveWordRight()
	case keyCtrlW:
		s.killWordBackward()
	case keyWordBackspace:
		s.killAlnumWordBackward()
	case keyWordDelete:
		s.killWordForward()
	case keyCtrlU:
		s.killToStart()
	case keyCtrlK:
		s.killToEnd()
	case keyCtrlY:
		s.yank()
	case keyCtrlT:
		s.transposeChars()
	case keyCtrlUndo:
		s.undoEdit()
	case keyCtrlL:
		s.clearScreenAndRedraw()
	case keyCtrlR:
		s.startReverseSearch()
	case keyCtrlC:
		s.handleInterrupt()
	case keyCtrlD:
		if len(s.line) == 0 {
			s.emit([]byte("\r\nGoodbye!\r\n"))
			s.closeDone()
		} else {
			s.deleteForward()
		}
	case keyRune:
		s.insertRune(ev.r)
	}
}
