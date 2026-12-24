// Command zedlantern is ZedSecure's Lantern core.
//
// It runs radiance's backend with a SOCKS/HTTP mixed inbound (the `novpn` build tag),
// driven as one child process: the flags and the `[lantern] ...` stdout contract are
// exactly what LanternController.kt passes and parses.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/getlantern/radiance/backend"
	"github.com/getlantern/radiance/vpn"
)

// emit writes one contract line. LanternController.kt matches `^\[lantern]\s*(.*)$`
// and reacts to the prefixes `listening`, `proxy ok` and `exit`.
func emit(ev string) { fmt.Println("[lantern] " + ev) }

func flagValue(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

// newDeviceID makes a RFC 4122 v4 UUID. Radiance refuses to create a user without one,
// and on android it will not generate one for us.
func newDeviceID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ensureDeviceID returns the device id persisted in dir, seeding one when absent.
// Radiance's account API rejects requests without a device id and, on android, never
// generates one itself, so an unseeded run fails user creation until the id is written.
func ensureDeviceID(dir string) string {
	_ = os.MkdirAll(dir, 0o700)
	path := filepath.Join(dir, "settings.json")
	values := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &values)
	}
	if id, ok := values["device_id"].(string); ok && id != "" {
		return id
	}
	id := newDeviceID()
	values["device_id"] = id
	if raw, err := json.Marshal(values); err == nil {
		_ = os.WriteFile(path, raw, 0o600)
	}
	return id
}

func portAccepting(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func main() {
	args := os.Args[1:]
	socks := flagValue(args, "-socks")
	configDir := flagValue(args, "-configdir")
	// -server <tag> pins the connect to that one radiance server (the
	// tag from servers.json, chosen in the profile's edit sheet);
	// absent or empty means radiance auto-selects.
	serverTag := flagValue(args, "-server")
	control := hasFlag(args, "-control")
	if configDir == "" {
		configDir = "."
	}
	if socks == "" {
		socks = "127.0.0.1:20840"
	}

	// LanternController.kt also passes -http, -sysdns and -localdns: the novpn mixed inbound serves
	// SOCKS and HTTP on one port and radiance owns DNS, so they are only consumed to accept them.
	_ = flagValue(args, "-http")
	_ = flagValue(args, "-sysdns")
	_ = flagValue(args, "-localdns")
	// The novpn inbound reads these when the box is built, so they must precede ConnectVPN.
	os.Setenv("RADIANCE_SOCKS_ADDRESS", socks)
	os.Setenv("RADIANCE_DATA_PATH", configDir)
	os.Setenv("RADIANCE_LOG_PATH", configDir)
	// Default to warn so stdout carries the contract lines plus real problems, not per-request INFO.
	if os.Getenv("RADIANCE_LOG_LEVEL") == "" {
		os.Setenv("RADIANCE_LOG_LEVEL", "warn")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// `-control`: hold the child's life in the parent's hands. When the parent dies the
	// pipe closes, this fires, and no core is left holding the port.
	if control {
		go func() {
			buf := make([]byte, 1)
			for {
				if _, err := os.Stdin.Read(buf); err != nil {
					stop()
					return
				}
			}
		}()
	}

	failed := func(err error) {
		fmt.Println("[lantern] error " + err.Error())
		emit("exit 1")
		os.Exit(1)
	}
	be, err := backend.NewLocalBackend(ctx, backend.Options{
		DataDir:  configDir,
		LogDir:   configDir,
		DeviceID: ensureDeviceID(configDir),
	})
	if err != nil {
		failed(err)
	}
	defer be.Close()

	be.Start()

	tag := vpn.AutoSelectTag
	if serverTag != "" {
		tag = serverTag
		// Say which server was pinned, so a failure below is honestly
		// attributable to the selection — there is no silent fallback
		// to auto-select when a pinned server does not connect.
		emit("selected server " + serverTag)
	}
	if err := be.ConnectVPN(ctx, tag); err != nil {
		if serverTag != "" {
			failed(fmt.Errorf("selected server %s: %w", serverTag, err))
		}
		failed(err)
	}
	defer be.DisconnectVPN()

	// The box only listens once connected, so confirm the port before claiming it.
	deadline := time.Now().Add(15 * time.Second)
	for !portAccepting(socks) {
		if time.Now().After(deadline) {
			failed(fmt.Errorf("SOCKS %s never opened", socks))
		}
		select {
		case <-ctx.Done():
			emit("exit 0")
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
	emit("listening")
	emit("proxy ok")

	<-ctx.Done()
	emit("exit 0")
}
