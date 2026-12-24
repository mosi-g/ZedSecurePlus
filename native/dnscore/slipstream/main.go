// Command zedslipstream is the process core for the "slipstream"
// engine. slipstream-rust's client (Mygod/slipstream-rust, Apache-2.0)
// has no SOCKS5 listener and no public-key argument: it exposes a raw
// TCP port whose streams land on the server's fixed --target-address.
// This shim speaks the uniform dnscore contract (see
// native/dnscore/README.md):
//
//	--domain <zone> --resolvers <host[:port],...> --listen <host:port>
//	--pubkey <optional server cert PEM> --workdir <dir>
//
// by supervising the sibling libslipstream-client.so (the unmodified
// Rust client, shipped next to this binary in jniLibs) on a private
// loopback port and forwarding --listen to it byte for byte. The
// forwarded bytes are whatever the app sends -- in practice SOCKS5 --
// so the slipstream server's target must be a SOCKS5 server for the
// tunnel to carry addressed traffic. --pubkey, when it holds a PEM
// certificate, is written to the workdir and passed as --cert pinning;
// any other non-empty value is ignored with a warning.
//
// get-cores.sh builds this file standalone (no upstream module) for
// android/arm64 as libslipstream.so.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("[slipstream] ")
	domain := flag.String("domain", "", "tunnel domain")
	resolvers := flag.String("resolvers", "", "comma-separated resolvers, host[:port]")
	listen := flag.String("listen", "127.0.0.1:10850", "forward listen address (SOCKS5 bytes pass through)")
	pubkey := flag.String("pubkey", "", "optional server certificate PEM for --cert pinning")
	workdir := flag.String("workdir", "", "directory for the generated cert file")
	_ = flag.String("upstream-socks", "", "unsupported by slipstream; must be empty")
	flag.Parse()

	if *domain == "" {
		log.Fatal("--domain is required")
	}
	paths := normalizeResolvers(*resolvers)
	if len(paths) == 0 {
		log.Fatal("--resolvers: no usable UDP resolver (host[:port] entries required)")
	}

	self, err := os.Executable()
	if err != nil {
		log.Fatalf("locate self: %v", err)
	}
	clientBin := filepath.Join(filepath.Dir(self), "libslipstream-client.so")
	if st, err := os.Stat(clientBin); err != nil || st.IsDir() {
		log.Fatalf("slipstream client core missing next to shim: %s", clientBin)
	}

	internalPort, err := freePort()
	if err != nil {
		log.Fatalf("pick internal port: %v", err)
	}
	args := []string{
		"--tcp-listen-host", "127.0.0.1",
		"--tcp-listen-port", fmt.Sprint(internalPort),
		"--domain", *domain,
	}
	for _, r := range paths {
		args = append(args, "--resolver", r)
	}
	if cert := certFile(*pubkey, *workdir); cert != "" {
		args = append(args, "--cert", cert)
	}

	cmd := exec.Command(clientBin, args...)
	cmd.Dir = *workdir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		log.Fatalf("client stdout: %v", err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		log.Fatalf("start slipstream client: %v", err)
	}
	go func() {
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 64*1024)
		for sc.Scan() {
			fmt.Printf("[slipstream-client] %s\n", sc.Text())
		}
	}()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sig
		cmd.Process.Signal(syscall.SIGTERM)
		time.Sleep(2 * time.Second)
		cmd.Process.Kill()
		os.Exit(0)
	}()

	internal := fmt.Sprintf("127.0.0.1:%d", internalPort)
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case err := <-exited:
			log.Fatalf("slipstream client exited during startup: %v", err)
		default:
		}
		if c, err := net.DialTimeout("tcp", internal, 500*time.Millisecond); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			cmd.Process.Kill()
			log.Fatal("slipstream client did not open its TCP port in 30s")
		}
		time.Sleep(200 * time.Millisecond)
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		cmd.Process.Kill()
		log.Fatalf("listen %s: %v", *listen, err)
	}
	fmt.Printf("[slipstream] listening %s zone=%s resolvers=%s (forwarding to client :%d; server target must speak SOCKS5)\n",
		*listen, *domain, strings.Join(paths, ","), internalPort)

	go func() {
		if err := <-exited; err != nil {
			log.Fatalf("slipstream client exited: %v", err)
		}
		log.Fatal("slipstream client exited")
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Fatalf("accept: %v", err)
		}
		go forward(conn, internal)
	}
}

func forward(conn net.Conn, internal string) {
	defer conn.Close()
	remote, err := net.DialTimeout("tcp", internal, 10*time.Second)
	if err != nil {
		log.Printf("dial client port: %v", err)
		return
	}
	defer remote.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(remote, conn); done <- struct{}{} }()
	go func() { io.Copy(conn, remote); done <- struct{}{} }()
	<-done
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// certFile turns the --pubkey value into a --cert path: a PEM block is
// written under the workdir, an existing file path is used as-is, and
// anything else (e.g. a dnstt-style hex key pasted by mistake) is
// ignored loudly rather than failing the tunnel.
func certFile(pubkey, workdir string) string {
	s := strings.TrimSpace(pubkey)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "BEGIN CERTIFICATE") {
		dir := workdir
		if dir == "" {
			dir = os.TempDir()
		}
		if err := os.MkdirAll(dir, 0o700); err != nil {
			log.Printf("warning: cannot create workdir for cert: %v; pinning disabled", err)
			return ""
		}
		path := filepath.Join(dir, "slipstream-cert.pem")
		if err := os.WriteFile(path, []byte(s+"\n"), 0o600); err != nil {
			log.Printf("warning: cannot write cert: %v; pinning disabled", err)
			return ""
		}
		return path
	}
	if _, err := os.Stat(s); err == nil {
		return s
	}
	log.Printf("warning: --pubkey is not a PEM certificate; slipstream has no key pinning, ignoring it (server identity is NOT verified)")
	return ""
}

func normalizeResolvers(csv string) []string {
	var out []string
	for _, entry := range strings.FieldsFunc(csv, func(r rune) bool { return r == ',' || r == '\n' }) {
		e := strings.TrimSpace(entry)
		if e == "" || strings.HasPrefix(e, "https://") || strings.HasPrefix(e, "http://") {
			continue
		}
		e = strings.TrimPrefix(strings.TrimPrefix(e, "tcp://"), "tls://")
		hostPort := e
		if i := strings.IndexByte(e, '/'); i >= 0 {
			hostPort = e[:i] // keep a /recursive-style suffix on e itself
		}
		if _, _, err := net.SplitHostPort(hostPort); err != nil {
			e = net.JoinHostPort(strings.Trim(hostPort, "[]"), "53") + e[len(hostPort):]
		}
		out = append(out, e)
	}
	return out
}
