// Command zedcotten is the process core for the "cottendns" engine:
// WhiteDNS/CottenDNS (MIT) driven through its internal client with a
// generated TOML config, speaking the uniform dnscore contract (see
// native/dnscore/README.md):
//
//	--domain <zone> --resolvers <host[:port],...> --listen <host:port>
//	--pubkey <shared ENCRYPTION_KEY> --workdir <dir>
//
// get-cores.sh copies this file into the pinned CottenDNS checkout as
// cmd/zedcotten/main.go and builds it for android/arm64 as
// libcottedns.so. CottenDNS opens its SOCKS5 listener only after the
// resolver scan and MTU tests, so the port can take tens of seconds to
// appear; the app waits for it and reports the wait in its log.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"cottendns-go/internal/client"
	"cottendns-go/internal/config"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("[cottendns] ")
	domain := flag.String("domain", "", "tunnel domain")
	resolvers := flag.String("resolvers", "", "comma-separated resolvers, host[:port]")
	listen := flag.String("listen", "127.0.0.1:10850", "SOCKS5 listen address")
	pubkey := flag.String("pubkey", "", "shared ENCRYPTION_KEY (must match the server)")
	workdir := flag.String("workdir", "", "directory for the generated config and resolver list")
	_ = flag.String("upstream-socks", "", "unsupported by CottenDNS; must be empty")
	encMethod := flag.Int("encryption-method", 1, "DATA_ENCRYPTION_METHOD 0..5, must match the server (whitedns.profile encryption_method)")
	flag.Parse()

	if *domain == "" {
		log.Fatal("--domain is required")
	}
	if strings.TrimSpace(*pubkey) == "" {
		log.Fatal("--pubkey (the CottenDNS ENCRYPTION_KEY) is required")
	}
	host, portStr, err := net.SplitHostPort(*listen)
	if err != nil {
		log.Fatalf("--listen %q: %v", *listen, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		log.Fatalf("--listen %q: bad port", *listen)
	}
	paths := normalizeResolvers(*resolvers)
	if len(paths) == 0 {
		log.Fatal("--resolvers: no usable resolver (host[:port] entries required)")
	}

	dir := *workdir
	if dir == "" {
		dir = filepath.Join(os.TempDir(), "zedcotten")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("workdir: %v", err)
	}
	// Only the keys the app owns are written; everything else keeps the
	// upstream defaults from defaultClientConfig. LOG_TO_FILE stays off
	// so the core writes nothing but stdout/stderr (the app tails it).
	if *encMethod < 0 || *encMethod > 5 {
		log.Fatalf("--encryption-method %d: want 0..5", *encMethod)
	}
	// WhiteDNS profiles may carry several comma-separated server
	// domains; CottenDNS takes them all as its DOMAINS list.
	var domainList []string
	for _, d := range strings.Split(*domain, ",") {
		if d = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(d), ".")); d != "" {
			domainList = append(domainList, tomlString(d))
		}
	}
	if len(domainList) == 0 {
		log.Fatal("--domain: no usable domain")
	}
	// MTU bounds must be explicit: the upstream defaults
	// (MIN_UPLOAD_MTU=100, MIN_DOWNLOAD_MTU=1000) exceed what a long
	// panel account domain can carry once the AEAD methods (3/4/5)
	// add their 28-byte nonce+tag overhead — the upload binary
	// search then has high < low and every resolver is rejected
	// instantly with UPLOAD_MTU value=0 without a single probe
	// being sent. These are the bounds the WhiteDNS app ships
	// (learned from its source, values only).
	toml := fmt.Sprintf(`DOMAINS = [%s]
ENCRYPTION_KEY = %s
DATA_ENCRYPTION_METHOD = %d
PROTOCOL_TYPE = "SOCKS5"
LISTEN_IP = %s
LISTEN_PORT = %d
SOCKS5_AUTH = false
LOCAL_DNS_ENABLED = false
STARTUP_MODE = "resolvers"
MIN_UPLOAD_MTU = 40
MAX_UPLOAD_MTU = 140
MIN_DOWNLOAD_MTU = 300
MAX_DOWNLOAD_MTU = 3000
MTU_TEST_TIMEOUT_RESOLVERS = 2.5
FAST_CONNECT = true
LOG_TO_FILE = false
LOG_LEVEL = "INFO"
`, strings.Join(domainList, ", "), tomlString(strings.TrimSpace(*pubkey)), *encMethod, tomlString(host), port)
	configPath := filepath.Join(dir, "client_config.toml")
	if err := os.WriteFile(configPath, []byte(toml), 0o600); err != nil {
		log.Fatalf("write config: %v", err)
	}
	resolversPath := filepath.Join(dir, "client_resolvers.txt")
	if err := os.WriteFile(resolversPath, []byte(strings.Join(paths, "\n")+"\n"), 0o600); err != nil {
		log.Fatalf("write resolvers: %v", err)
	}

	app, err := client.Bootstrap(configPath, config.ClientConfigOverrides{
		ResolversFilePath: &resolversPath,
	})
	if err != nil {
		log.Fatalf("bootstrap: %v", err)
	}
	fmt.Printf("[cottendns] starting zone=%s resolvers=%s socks=%s (port opens after scan+MTU)\n",
		*domain, strings.Join(paths, ","), *listen)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := app.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatalf("run: %v", err)
	}
}

// tomlString quotes s as a TOML basic string.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// normalizeResolvers keeps host[:port] entries for the resolver file:
// scheme prefixes from the app profile are stripped and DoH URLs are
// dropped (the generated config uses the plain UDP resolver list).
func normalizeResolvers(csv string) []string {
	var out []string
	for _, entry := range strings.FieldsFunc(csv, func(r rune) bool { return r == ',' || r == '\n' }) {
		e := strings.TrimSpace(entry)
		if e == "" || strings.HasPrefix(e, "https://") || strings.HasPrefix(e, "http://") {
			continue
		}
		e = strings.TrimPrefix(strings.TrimPrefix(e, "tcp://"), "tls://")
		out = append(out, e)
	}
	return out
}
