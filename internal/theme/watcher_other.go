//go:build !linux

package theme

// Watcher is a no-op theme watcher on non-Linux platforms where Omarchy is unavailable.
type Watcher struct{}

// StartWatcher returns nil cleanly on non-Linux platforms.
func StartWatcher(currentDir string, onChange func(Palette)) (*Watcher, error) {
	return nil, nil
}

// Close stops the watcher (no-op on non-Linux platforms).
func (w *Watcher) Close() {}
