package theme

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseColorsTOMLQuotedBareAndComments(t *testing.T) {
	sample := `
mode = "light"
accent = "#3264eb" # primary accent
selection = '#d0d0d0'
muted = #9e9e9e # inline comment
background = "#fafafa"
dark_background = "#ececec"
darker_background = "#dedede"
lighter_background = "#f5f5f5"
foreground = "#212121"
red = "#c900c4"
green = "#4a2fd0"
`
	p := ParseColorsTOML(sample, "test-light")
	if p.Source != "omarchy" || !p.IsLight || p.Mode != "light" {
		t.Fatalf("expected light omarchy palette, got %+v", p)
	}
	if p.Accent != "#3264eb" || p.AccentForeground != "#ffffff" {
		t.Fatalf("unexpected accent/fg: %+v", p)
	}
	if p.Muted != "#9e9e9e" || p.Selection != "#d0d0d0" {
		t.Fatalf("failed parsing bare/single-quoted values: %+v", p)
	}
}

func TestParseColorsTOMLDarkFallbackLuminance(t *testing.T) {
	sample := `
accent = "#FFD60A"
background = "#111318"
foreground = "#e2e8f0"
`
	p := ParseColorsTOML(sample, "custom-dark")
	if p.IsLight || p.Mode != "dark" {
		t.Fatalf("expected dark mode inferred from luminance, got %+v", p)
	}
	if p.AccentForeground != "#111111" {
		t.Fatalf("expected dark text on bright yellow accent, got %q", p.AccentForeground)
	}
}

func TestLoadOmarchyThemeFromDirFallbackAndPresent(t *testing.T) {
	missing := LoadOmarchyThemeFromDir(filepath.Join(t.TempDir(), "nonexistent"))
	if missing.Source != "system" {
		t.Fatalf("expected system fallback when missing, got %+v", missing)
	}

	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "theme"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "theme.name"), []byte("flexoki-light\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "theme", "colors.toml"), []byte("mode = \"light\"\nbackground = \"#fffcf0\"\nforeground = \"#100f0f\"\naccent = \"#205ea6\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	p := LoadOmarchyThemeFromDir(dir)
	if p.Source != "omarchy" || p.Name != "flexoki-light" || !p.IsLight {
		t.Fatalf("unexpected loaded palette: %+v", p)
	}
}
