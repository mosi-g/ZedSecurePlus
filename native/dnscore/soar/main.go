// Command zedsoar is the process core for the "soar" DNS-tunnel engine:
// getlantern/soar (Apache-2.0) behind a plain SOCKS5 listener, speaking
// the uniform dnscore contract (see native/dnscore/README.md):
//
//	--domain <zone> --resolvers <host:port,...> --listen <host:port>
//	--pubkey <base64-or-hex Ed25519 server key> [--workdir <dir>]
//
// get-cores.sh copies this file into the pinned soar checkout as
// cmd/zedsoar/main.go and builds it for android/arm64 as libsoar.so.
// Soar streams are TCP-only, so SOCKS5 UDP ASSOCIATE is refused; the
// server also decides which destination ports it will dial (the
// reference server allows 80/443 by default).
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/getlantern/soar"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("[soar] ")
	domain := flag.String("domain", "", "tunnel zone, e.g. t.example.com")
	resolvers := flag.String("resolvers", "", "comma-separated recursive resolvers, host[:port]")
	listen := flag.String("listen", "127.0.0.1:10850", "SOCKS5 listen address")
	pubkey := flag.String("pubkey", "", "server Ed25519 public key, base64 or hex")
	candidates := flag.String("candidates", "", "extra resolvers for discovery to vet, host[:port] list")
	discoveryCountry := flag.String("discovery-country", "", "ISO country for bundled discovery lists, e.g. IR")
	_ = flag.String("workdir", "", "unused; accepted for the uniform contract")
	_ = flag.String("upstream-socks", "", "unsupported by soar; must be empty")
	flag.Parse()

	if *domain == "" {
		log.Fatal("--domain is required")
	}
	key, err := parseKey(*pubkey)
	if err != nil {
		log.Fatalf("--pubkey: %v", err)
	}
	paths := normalizeResolvers(*resolvers)
	if len(paths) == 0 {
		log.Fatal("--resolvers: no usable UDP resolver (host[:port] entries required)")
	}
	// Discovery vets candidates by the tunnel's own authenticated
	// handshake and replaces paths that stop answering. Without it a
	// fixed resolver set that hits rate limiting loses the session
	// ("no authenticated answers; session presumed lost") and never
	// recovers. Candidates are the profile's own resolvers first;
	// the country list is upstream's bundled in-country set.
	cands := normalizeResolvers(*candidates)
	// Gentle discovery: upstream defaults (Want 16, Concurrency
	// 16, Pace 20ms) probe candidates in a burst that itself
	// rate-limits resolvers on filtered networks. WhiteDNS's
	// official client ships Want 2 / Concurrency 2 / Pace 1s for
	// the same engine; stay near that.
	discovery := soar.Discovery{
		Enabled:     len(cands) > 0 || *discoveryCountry != "",
		Country:     *discoveryCountry,
		Candidates:  cands,
		Want:        8,
		Concurrency: 2,
		Pace:        500 * time.Millisecond,
	}
	client, err := soar.NewClient(soar.Config{
		Zone:      *domain,
		ServerKey: key,
		Resolvers: paths,
		Discovery: discovery,
		// Middle ground vs the defaults (128/32): 64/16 starved
		// throughput once discovery kept the session alive, while
		// full defaults flood resolvers into rate limiting.
		MaxInflight:   96,
		MaxPathWindow: 24,
		MaxStreams:    128,
	})
	if err != nil {
		log.Fatalf("soar client: %v", err)
	}
	defer client.Close()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	// The handshake is lazy (first Dial), so "listening" only proves the
	// SOCKS port is open, not that the tunnel carries traffic.
	fmt.Printf("[soar] listening %s zone=%s resolvers=%s\n", *listen, *domain, strings.Join(paths, ","))

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
		<-sig
		ln.Close()
		client.Close()
		os.Exit(0)
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatalf("accept: %v", err)
		}
		go handleSocks(conn, client)
	}
}

func parseKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty")
	}
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
			return ed25519.PublicKey(raw), nil
		}
	}
	return nil, errors.New("want a 32-byte Ed25519 key in base64 (soar-server pubkey) or hex")
}

// normalizeResolvers keeps UDP-capable host[:port] entries: scheme
// prefixes from the app profile (tcp://, tls://) are stripped because
// soar manages its own UDP/TCP-53 paths per resolver, and DoH URLs are
// dropped (soar has no DoH transport).
func normalizeResolvers(csv string) []string {
	var out []string
	for _, entry := range strings.FieldsFunc(csv, func(r rune) bool { return r == ',' || r == '\n' }) {
		e := strings.TrimSpace(entry)
		if e == "" || strings.HasPrefix(e, "https://") || strings.HasPrefix(e, "http://") {
			continue
		}
		e = strings.TrimPrefix(strings.TrimPrefix(e, "tcp://"), "tls://")
		if i := strings.IndexByte(e, '/'); i >= 0 {
			e = e[:i]
		}
		if _, _, err := net.SplitHostPort(e); err != nil {
			e = net.JoinHostPort(strings.Trim(e, "[]"), "53")
		}
		out = append(out, e)
	}
	return out
}

func handleSocks(conn net.Conn, client *soar.Client) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil || head[0] != 5 {
		return
	}
	methods := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if _, err := conn.Write([]byte{5, 0}); err != nil { // no auth
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 5 {
		return
	}
	reply := func(code byte) {
		conn.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
	}
	if req[1] != 1 { // CONNECT only; soar has no UDP streams
		reply(7)
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return
		}
		b := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		reply(8)
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(conn, pb); err != nil {
		return
	}
	dest := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb))))

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	remote, err := client.DialContext(ctx, "tcp", dest)
	cancel()
	if err != nil {
		log.Printf("dial %s: %v", dest, err)
		reply(5)
		return
	}
	defer remote.Close()
	conn.SetDeadline(time.Time{})
	reply(0)
	// Dial success is only a stream open: the server may still refuse
	// the destination (its port policy) and close the stream, which
	// the client sees as a bare EOF. Log both ends of the relay so
	// the app log shows which destinations actually carried bytes.
	log.Printf("dial %s: stream open", dest)
	type relayResult struct {
		dir string
		n   int64
		err error
	}
	done := make(chan relayResult, 2)
	go func() {
		n, err := io.Copy(remote, conn)
		done <- relayResult{"up", n, err}
	}()
	go func() {
		n, err := io.Copy(conn, remote)
		done <- relayResult{"down", n, err}
	}()
	first := <-done
	log.Printf("dial %s: %s closed after %d bytes (err=%v)", dest, first.dir, first.n, first.err)
}
