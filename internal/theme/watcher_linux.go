//go:build linux

package theme

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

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
