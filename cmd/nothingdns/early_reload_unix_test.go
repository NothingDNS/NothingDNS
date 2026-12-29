//go:build unix

package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// F1033: SIGHUP while the server starts (systemctl reload right after a start)
// is carried out when it is ready. It used to end the process. The zone file
// is a named pipe, so the start waits for this test.
func TestSIGHUPDuringStart(t *testing.T) {
	dir := t.TempDir()
	pipe := filepath.Join(dir, "example.zone")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("no named pipes here: %v", err)
	}
	yaml := fmt.Sprintf("server:\n  bind:\n    - 127.0.0.1\n  port: %d\n  http:\n    enabled: false\nstorage:\n  data_dir: %s\ndnssec:\n  enabled: false\nzones:\n  - %s\n",
		bootRestoreFreePort(t, "udp"), filepath.Join(dir, "data"), pipe)
	zoneText := func(serial int) string {
		return fmt.Sprintf("$ORIGIN example.\n$TTL 60\n@ IN SOA ns h %d 1 1 1 1\n@ IN NS ns\nns IN A 192.0.2.1\n", serial)
	}
	// serve waits until the server opens the zone file, runs then, and
	// delivers the zone.
	serve := func(serial int, then func()) <-chan error {
		c := make(chan error, 1)
		go func() {
			f, err := os.OpenFile(pipe, os.O_WRONLY, 0)
			if err == nil {
				then()
				_, err = f.WriteString(zoneText(serial))
				f.Close()
			}
			c <- err
		}()
		return c
	}
	var exited <-chan error
	await := func(what string, c <-chan error) {
		t.Helper()
		select {
		case err := <-c:
			if err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		case err := <-exited:
			t.Fatalf("%s: server exited: %v", what, err)
		case <-time.After(20 * time.Second):
			t.Fatalf("%s: the zone file was not read", what)
		}
	}
	// replace puts something else in the place of the pipe that is open now, so
	// that whoever opens the zone file next does not share it.
	replace := func(create func() error) {
		if err := errors.Join(os.Remove(pipe), create()); err != nil {
			t.Error(err)
		}
	}
	// The signal may arrive a little after Kill, and the fake signal handler of
	// notifyReloadBoot does not take SIGHUP: wait for it before the start goes
	// on.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	started := serve(1, func() {
		_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
		<-hup
		replace(func() error { return syscall.Mkfifo(pipe, 0o600) })
	})
	_, _, exited = notifyReloadBoot(t, yaml, dir)
	await("start", started)
	await("reload", serve(2, func() { // a reload opens the file twice
		replace(func() error { return os.WriteFile(pipe, []byte(zoneText(2)), 0o600) })
	}))
}
