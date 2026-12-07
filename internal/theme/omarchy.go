package theme

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Palette represents the resolved UI color palette (either from Omarchy or system fallback).
type Palette struct {
	Source           string            `json:"source"` // "omarchy" or "system"
	Name             string            `json:"name,omitempty"`
	Mode             string            `json:"mode"` // "light" or "dark"
	IsLight          bool              `json:"is_light"`
	Accent           string            `json:"accent,omitempty"`
	AccentForeground string            `json:"accent_foreground,omitempty"`
	Background       string            `json:"background,omitempty"`
	Foreground       string            `json:"foreground,omitempty"`
	Selection        string            `json:"selection,omitempty"`
	Muted            string            `json:"muted,omitempty"`
	Colors           map[string]string `json:"colors,omitempty"`
}

// OmarchyStateDir returns the base directory for Omarchy's current theme state.
func OmarchyStateDir() string {
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, "omarchy", "current")
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "state", "omarchy", "current")
}

// LoadOmarchyTheme reads the active Omarchy theme from ~/.local/state/omarchy/current/theme/colors.toml.
// If Omarchy is not installed or colors.toml is unavailable, it returns Source: "system".
func LoadOmarchyTheme() Palette {
	return LoadOmarchyThemeFromDir(OmarchyStateDir())
}

// LoadOmarchyThemeFromDir loads colors.toml and theme.name from a specific Omarchy current dir.
func LoadOmarchyThemeFromDir(currentDir string) Palette {
	if currentDir == "" {
		return Palette{Source: "system"}
	}
	colorsPath := filepath.Join(currentDir, "theme", "colors.toml")
	raw, err := os.ReadFile(colorsPath)
	if err != nil {
		return Palette{Source: "system"}
	}

	nameBytes, _ := os.ReadFile(filepath.Join(currentDir, "theme.name"))
	themeName := strings.TrimSpace(string(nameBytes))

	return ParseColorsTOML(string(raw), themeName)
}

// ParseColorsTOML parses an Omarchy colors.toml file supporting quoted values, bare values, and inline comments.
func ParseColorsTOML(content, themeName string) Palette {
	colors := make(map[string]string)
	explicitMode := ""

	for _, rawLine := range strings.Split(content, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		val = stripTOMLValue(val)
		if key == "" || val == "" {
			continue
		}
		if key == "mode" {
			explicitMode = strings.ToLower(val)
			continue
		}
		colors[key] = val
	}

	if len(colors) == 0 {
		return Palette{Source: "system"}
	}

	bg := firstColor(colors, "background", "darker_background")
	fg := firstColor(colors, "foreground", "bright_foreground")
	accent := firstColor(colors, "accent", "blue", "cyan")
	selection := firstColor(colors, "selection", "darker_background")
	muted := firstColor(colors, "muted", "dark_foreground")

	isLight := false
	switch explicitMode {
	case "light":
		isLight = true
	case "dark":
		isLight = false
	default:
		isLight = isLightColor(bg)
	}
	mode := "dark"
	if isLight {
		mode = "light"
	}

	accentFg := "#ffffff"
	if isLightColor(accent) {
		accentFg = "#111111"
	}

	return Palette{
		Source:           "omarchy",
		Name:             themeName,
		Mode:             mode,
		IsLight:          isLight,
		Accent:           accent,
		AccentForeground: accentFg,
		Background:       bg,
		Foreground:       fg,
		Selection:        selection,
		Muted:            muted,
		Colors:           colors,
	}
}

func stripTOMLValue(val string) string {
	if len(val) == 0 {
		return ""
	}
	if val[0] == '"' || val[0] == '\'' {
		quote := val[0]
		end := strings.IndexByte(val[1:], quote)
		if end >= 0 {
			return strings.TrimSpace(val[1 : 1+end])
		}
		return strings.Trim(val, `"' `)
	}
	// Bare value: keep leading #hexcolor, strip trailing inline comment after whitespace+#.
	for i := 1; i < len(val); i++ {
		if val[i] == '#' && (val[i-1] == ' ' || val[i-1] == '\t') {
			val = val[:i]
			break
		}
	}
	return strings.TrimSpace(val)
}

func firstColor(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := m[k]; v != "" {
			return v
		}
	}
	return ""
}

// isLightColor computes perceived luminance of a #RRGGBB hex string.
func isLightColor(hexStr string) bool {
	s := strings.TrimPrefix(strings.TrimSpace(hexStr), "#")
	if len(s) == 3 {
		s = string([]byte{s[0], s[0], s[1], s[1], s[2], s[2]})
	}
	if len(s) != 6 {
		return false
	}
	r, err1 := strconv.ParseUint(s[0:2], 16, 8)
	g, err2 := strconv.ParseUint(s[2:4], 16, 8)
	b, err3 := strconv.ParseUint(s[4:6], 16, 8)
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	lum := (0.2126*float64(r) + 0.7152*float64(g) + 0.0722*float64(b)) / 255.0
	return lum > 0.55
}

// Watcher listens for Omarchy theme switches via Linux inotify without polling.
type Watcher struct {
	currentDir string
	onChange   func(Palette)
	fd         int
	stopCh     chan struct{}
	once       sync.Once
}

// StartWatcher starts an inotify-backed watcher on the Omarchy theme state directories.
// If inotify cannot watch the directories (e.g. Omarchy not installed), it returns nil cleanly.
func StartWatcher(currentDir string, onChange func(Palette)) (*Watcher, error) {
	if currentDir == "" || onChange == nil {
		return nil, nil
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("inotify init: %w", err)
	}

	w := &Watcher{
		currentDir: currentDir,
		onChange:   onChange,
		fd:         fd,
		stopCh:     make(chan struct{}),
	}
	if !w.armWatches() {
		_ = unix.Close(fd)
		return nil, nil
	}

	go w.loop()
	return w, nil
}

func (w *Watcher) armWatches() bool {
	const mask = unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_CREATE | unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_ATTRIB
	dirs := []string{
		w.currentDir,
		filepath.Join(w.currentDir, "theme"),
	}
	armed := false
	for _, d := range dirs {
		if _, err := os.Stat(d); err == nil {
			if _, err := unix.InotifyAddWatch(w.fd, d, mask); err == nil {
				armed = true
			}
		}
	}
	if !armed {
		parent := filepath.Dir(w.currentDir)
		if _, err := os.Stat(parent); err == nil {
			if _, err := unix.InotifyAddWatch(w.fd, parent, mask); err == nil {
				armed = true
			}
		}
	}
	return armed
}

func (w *Watcher) loop() {
	buf := make([]byte, 4096)
	pollFds := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}}

	for {
		select {
		case <-w.stopCh:
			return
		default:
		}

		n, err := unix.Poll(pollFds, 400)
		if err != nil {
			if err == unix.EINTR {
				continue
			}
			return
		}
		if n <= 0 {
			continue
		}

		readN, err := unix.Read(w.fd, buf)
		if err != nil || readN <= 0 {
			continue
		}

		relevant := false
		offset := 0
		for offset+unix.SizeofInotifyEvent <= readN {
			ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[offset]))
			nameStart := offset + unix.SizeofInotifyEvent
			nameEnd := nameStart + int(ev.Len)
			name := ""
			if nameEnd <= readN && ev.Len > 0 {
				name = strings.TrimRight(string(buf[nameStart:nameEnd]), "\x00")
			}
			if name == "" || name == "colors.toml" || name == "theme" || name == "theme.name" || name == "theme.generation" {
				relevant = true
			}
			offset = nameEnd
		}

		if relevant {
			// Debounce slightly so atomic theme replacement finishes writing all files.
			time.Sleep(80 * time.Millisecond)
			w.armWatches()
			w.onChange(LoadOmarchyThemeFromDir(w.currentDir))
		}
	}
}

// Close stops the watcher and closes the inotify descriptor.
func (w *Watcher) Close() {
	if w == nil {
		return
	}
	w.once.Do(func() {
		close(w.stopCh)
		_ = unix.Close(w.fd)
	})
}
