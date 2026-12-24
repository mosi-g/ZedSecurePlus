// Command zednoiz is the process core for the "noizdns" engine:
// anonvector/noizdns (AGPL-3.0) through its mobile client API, speaking
// the uniform dnscore contract (see native/dnscore/README.md):
//
//	--domain <zone> --resolvers <addr,...> --listen <host:port>
//	--pubkey <64-hex server key> [--workdir <dir>]
//	[--upstream-socks <host:port>]
//
// Resolver entries keep their transport scheme (plain host:port for UDP,
// tcp://, tls:// for DoT, https:// for DoH), matching the mobile API's
// dnsAddr. Noiz mode and stealth label splitting are always on: they are
// the reason to pick this engine over plain dnstt.
//
// get-cores.sh copies this file into the pinned noizdns checkout as
// cmd/zednoiz/main.go and builds it for android/arm64 as libnoizdns.so.
// That build is best-effort in CI (loud warning, core absent, app
// reports the engine unavailable) because the upstream repository has
// not always been fetchable.
package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"noizdns/mobile"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("[noizdns] ")
	domain := flag.String("domain", "", "tunnel domain")
	resolvers := flag.String("resolvers", "", "comma-separated resolver addresses (host:port, tcp://, tls:// or https://)")
	listen := flag.String("listen", "127.0.0.1:10850", "SOCKS5 listen address")
	pubkey := flag.String("pubkey", "", "server public key, 64 hex characters (base64 also accepted)")
	_ = flag.String("workdir", "", "unused; accepted for the uniform contract")
	upstream := flag.String("upstream-socks", "", "optional SOCKS5 proxy the DNS transport itself goes through")
	flag.Parse()

	if *domain == "" {
		log.Fatal("--domain is required")
	}
	keyHex, err := normalizeKey(*pubkey)
	if err != nil {
		log.Fatalf("--pubkey: %v", err)
	}
	var paths []string
	for _, entry := range strings.FieldsFunc(*resolvers, func(r rune) bool { return r == ',' || r == '\n' }) {
		if e := strings.TrimSpace(entry); e != "" {
			paths = append(paths, e)
		}
	}
	if len(paths) == 0 {
		log.Fatal("--resolvers: at least one resolver is required")
	}

	client, err := mobile.NewClient(strings.Join(paths, ","), *domain, keyHex, *listen)
	if err != nil {
		log.Fatalf("noizdns client: %v", err)
	}
	client.SetNoizMode(true)
	client.SetStealthMode(true)
	if *upstream != "" {
		client.SetSOCKS5Proxy(*upstream, "", "")
	}
	if err := client.Start(); err != nil {
		log.Fatalf("start: %v", err)
	}
	fmt.Printf("[noizdns] listening %s zone=%s resolvers=%s\n", *listen, *domain, strings.Join(paths, ","))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	done := make(chan struct{})
	go func() { client.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func normalizeKey(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("empty")
	}
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == 32 {
		return strings.ToLower(s), nil
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == 32 {
			return hex.EncodeToString(raw), nil
		}
	}
	return "", errors.New("want the 32-byte server key as 64 hex characters")
}
