package version

import "strings"

// Version metadata, optionally overridden at link time via -ldflags.
var (
	Version   = "1.0.0"
	Commit    = ""
	BuildDate = ""
)

// String formats the Carcará version string with optional commit and build date metadata.
func String() string {
	base := "v" + strings.TrimPrefix(Version, "v")
	var meta []string
	if Commit != "" {
		meta = append(meta, Commit)
	}
	if BuildDate != "" {
		meta = append(meta, BuildDate)
	}
	if len(meta) == 0 {
		return base
	}
	return base + " (" + strings.Join(meta, ", ") + ")"
}
