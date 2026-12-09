package theme

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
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
