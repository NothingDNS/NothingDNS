package blocklist

import (
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/nothingdns/nothingdns/internal/util"
)

const (
	// The first retry of a failed download, and the longest pause between
	// two retries (the pause doubles).
	firstRetryPause = 30 * time.Second
	maxRetryPause   = 30 * time.Minute
	// maxParallelFetches bounds the memory lists take while they are read.
	maxParallelFetches = 4
)

// CheckURL reports why a URL source can never be downloaded: only https and a
// public IP address as host are allowed.
func CheckURL(url string) error { return validateBlocklistURL(url) }

// Start loads the configured sources of a new blocklist for a server that
// must run even if a source is unavailable (F1034, F1035). A file that cannot
// be read is logged and left out. URLs are downloaded in the background, and
// Start waits for their first attempt no longer than wait. A failed download
// is logged and repeated until it succeeds, the source is removed, or Close.
//
// previous is the blocklist this one replaces (nil at start): a source that
// both have keeps its entries until it can be read again.
func (bl *Blocklist) Start(previous *Blocklist, wait time.Duration) {
	known := previous.loadedSources()

	bl.mu.Lock()
	for _, file := range bl.files {
		if err := bl.loadFile(file); err != nil {
			// Drop what was read before the error.
			delete(bl.sourceEntries, file)
			state := "NOT USED, its names are not blocked"
			if entries, ok := known[file]; ok {
				bl.sourceEntries[file] = entries
				state = fmt.Sprintf("its previous %d entries stay in use", len(entries))
			}
			if !bl.enabled.Load() {
				state = "blocklist disabled"
			}
			util.Warnf("blocklist: cannot read file %s: %v (%s); reload when it is back", file, err, state)
			bl.rebuildEntriesLocked()
		}
	}
	var urls []string
	for _, url := range bl.urls {
		if containsString(urls, url) {
			continue
		}
		if err := validateBlocklistURL(url); err != nil {
			util.Warnf("blocklist: %s is NOT USED, correct or remove it: %v", url, err)
			continue
		}
		urls = append(urls, url)
		if entries, ok := known[url]; ok {
			bl.installURL(url, entries)
		}
	}
	bl.mu.Unlock()

	var mu sync.Mutex
	pending := make(map[string]bool, len(urls))
	for _, url := range urls {
		pending[url] = true
	}
	firstDone := make(chan struct{}, len(urls))
	slots := make(chan struct{}, maxParallelFetches)
	for _, url := range urls {
		go bl.download(url, slots, func() {
			mu.Lock()
			delete(pending, url)
			mu.Unlock()
			firstDone <- struct{}{}
		})
	}

	timeout := time.NewTimer(wait)
	defer timeout.Stop()
	for range urls {
		select {
		case <-firstDone:
		case <-timeout.C:
			mu.Lock()
			var late []string
			for _, url := range urls {
				if pending[url] {
					late = append(late, url)
				}
			}
			mu.Unlock()
			if len(late) > 0 && bl.enabled.Load() {
				util.Warnf("blocklist: not waiting any longer for %s, the download goes on in the background", strings.Join(late, ", "))
			}
			return
		}
	}
}

// download fetches url until it succeeds, the source is removed, or Close.
// attempted is called after the first attempt.
func (bl *Blocklist) download(url string, slots chan struct{}, attempted func()) {
	defer func() {
		if attempted != nil {
			attempted()
		}
	}()
	pause := bl.retryPause
	for failures := 0; ; failures++ {
		select {
		case slots <- struct{}{}:
		case <-bl.ctx.Done():
			return
		}
		entries, err := bl.fetchURL(bl.ctx, url)
		<-slots
		if err == nil {
			if n, ok := bl.publish(url, entries); ok && failures > 0 {
				util.Infof("blocklist: %s downloaded, %d entries", url, n)
			}
			return
		}
		kept, wanted := bl.urlState(url)
		if !wanted {
			return
		}
		state := "its names are NOT BLOCKED until then"
		if kept > 0 {
			state = fmt.Sprintf("its previous %d entries stay in use", kept)
		}
		if !bl.enabled.Load() {
			state = "blocklist disabled"
		}
		util.Warnf("blocklist: %v; next attempt in %s (%s)", err, pause, state)
		if attempted != nil {
			attempted()
			attempted = nil
		}
		select {
		case <-time.After(pause):
		case <-bl.ctx.Done():
			return
		}
		pause = min(2*pause, maxRetryPause)
		if _, wanted := bl.urlState(url); !wanted {
			return
		}
	}
}

// publish installs a downloaded list, unless the blocklist was closed or the
// source removed in the meantime.
func (bl *Blocklist) publish(url string, entries map[string]Entry) (int, bool) {
	bl.mu.Lock()
	defer bl.mu.Unlock()
	if bl.ctx.Err() != nil || !containsString(bl.urls, url) {
		return 0, false
	}
	_, replaces := bl.sourceEntries[url]
	bl.installURL(url, entries)
	if replaces {
		bl.rebuildEntriesLocked()
	}
	return len(entries), true
}

// urlState returns how many entries a URL source has, and whether it is still
// wanted.
func (bl *Blocklist) urlState(url string) (entries int, wanted bool) {
	bl.mu.RLock()
	defer bl.mu.RUnlock()
	return len(bl.sourceEntries[url]), bl.ctx.Err() == nil && containsString(bl.urls, url)
}

// loadedSources returns the entries of every source that has been read. The
// maps are shared: once read, a source's map is replaced, never changed.
func (bl *Blocklist) loadedSources() map[string]map[string]Entry {
	if bl == nil {
		return nil
	}
	bl.mu.RLock()
	defer bl.mu.RUnlock()
	return maps.Clone(bl.sourceEntries)
}
