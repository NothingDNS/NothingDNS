package blocklist

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

const startURL = "https://198.51.100.1/list.txt"

// scriptedTransport hands every request to the test, which answers it.
type scriptedTransport struct{ requests chan chan string }

// RoundTrip fails when the answer is empty.
func (s scriptedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	reply := make(chan string, 1)
	select {
	case s.requests <- reply:
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
	select {
	case body := <-reply:
		if body == "" {
			return nil, errors.New("network is unreachable")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	case <-req.Context().Done():
		return nil, req.Context().Err()
	}
}

func (s scriptedTransport) next(t *testing.T) chan string {
	t.Helper()
	select {
	case r := <-s.requests:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no download attempt")
		return nil
	}
}

func startScripted(t *testing.T, previous *Blocklist) (*Blocklist, scriptedTransport) {
	t.Helper()
	bl := New(Config{Enabled: true, URLs: []string{startURL}})
	tr := scriptedTransport{requests: make(chan chan string)}
	bl.httpClient.Transport = tr
	bl.retryPause = time.Millisecond
	t.Cleanup(func() { _ = bl.Close() })
	if err := bl.Start(previous, 0); err != nil {
		t.Fatal(err)
	}
	return bl, tr
}

func waitBlocked(t *testing.T, bl *Blocklist, name string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); !bl.IsBlocked(name); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%s is not blocked", name)
		}
	}
}

// A failed download is repeated until it succeeds, and a list that a reload
// carried over stays in use until then (F1034).
func TestStartRetriesDownload(t *testing.T) {
	previous := New(Config{Enabled: true, URLs: []string{startURL}})
	previous.installURL(startURL, map[string]Entry{"old.example": {Domain: "old.example"}})

	bl, tr := startScripted(t, previous)
	tr.next(t) <- ""
	tr.next(t) <- ""
	reply := tr.next(t)
	if !bl.IsBlocked("old.example") {
		t.Error("the entries from before the reload are gone while the list cannot be downloaded")
	}
	reply <- "0.0.0.0 new.example\n"
	waitBlocked(t, bl, "new.example")
	if bl.IsBlocked("old.example") || bl.Stats().TotalBlocks != 1 {
		t.Errorf("the old list is still in use, %d entries", bl.Stats().TotalBlocks)
	}
}

// A download that ends after the source was removed, or after the blocklist
// was replaced (Close), must not bring the list back.
func TestLateDownloadIsDropped(t *testing.T) {
	for name, end := range map[string]func(*Blocklist) error{
		"removed": func(bl *Blocklist) error { return bl.RemoveSource(startURL) },
		"closed":  (*Blocklist).Close,
	} {
		t.Run(name, func(t *testing.T) {
			bl, tr := startScripted(t, nil)
			tr.next(t)
			entries := map[string]Entry{"late.example": {Domain: "late.example"}}
			if err := end(bl); err != nil {
				t.Fatal(err)
			}
			if _, ok := bl.publish(startURL, entries); ok || bl.IsBlocked("late.example") || len(bl.GetEntries()) != 0 {
				t.Error("a late download was applied")
			}
		})
	}
}

// After Close no attempt is made any more, and one in progress is cancelled.
func TestCloseEndsDownloads(t *testing.T) {
	bl := New(Config{Enabled: true})
	bl.urls = []string{startURL}
	tr := scriptedTransport{requests: make(chan chan string)}
	bl.httpClient.Transport = tr
	done := make(chan struct{})
	go func() {
		bl.download(startURL, make(chan struct{}, 1), nil)
		close(done)
	}()
	tr.next(t) // in progress, never answered
	if err := bl.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the download goes on after Close")
	}
}

// Start returns after wait although no server has answered.
func TestStartDoesNotWaitForSilentServers(t *testing.T) {
	bl := New(Config{Enabled: true, URLs: []string{startURL, "https://198.51.100.2/a", "https://198.51.100.3/a"}})
	bl.httpClient.Transport = scriptedTransport{requests: make(chan chan string)}
	defer bl.Close()
	done := make(chan error, 1)
	go func() { done <- bl.Start(nil, 10*time.Millisecond) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Start waits for silent servers")
	}
}
