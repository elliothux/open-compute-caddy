//go:build windows

package npipe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

var testPipeSeq atomic.Uint64

func uniquePipe(role string) string {
	return fmt.Sprintf(`%s%s-%d-%d`, PipePrefix, role, os.Getpid(), testPipeSeq.Add(1))
}

func pipeHTTPClient(pipePath string) *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return DialContext(ctx, pipePath)
			},
		},
	}
}

func adaptCaddyfile(t *testing.T, input string) []byte {
	t.Helper()
	adapter := caddyconfig.GetAdapter("caddyfile")
	if adapter == nil {
		t.Fatal("caddyfile adapter not registered")
	}
	out, warnings, err := adapter.Adapt([]byte(input), nil)
	if err != nil {
		t.Fatalf("adapt Caddyfile: %v\ninput:\n%s", err, input)
	}
	if len(warnings) > 0 {
		t.Logf("caddyfile warnings: %+v", warnings)
	}
	return out
}

func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestCurrentUserSDDLIsRestricted(t *testing.T) {
	sddl, err := CurrentUserSDDL()
	if err != nil {
		t.Fatalf("CurrentUserSDDL: %v", err)
	}
	if !strings.Contains(sddl, "D:P(") {
		t.Fatalf("expected protected DACL in SDDL, got %q", sddl)
	}
	for _, forbidden := range []string{";;;WD)", ";;;BU)", ";;;AN)", ";;;NU)"} {
		if strings.Contains(sddl, forbidden) {
			t.Fatalf("SDDL %q grants broad access %q", sddl, forbidden)
		}
	}
}

func TestAdminListenerOverNamedPipe(t *testing.T) {
	adminPipe := uniquePipe("test-admin")
	caddyfileText := fmt.Sprintf(`{
	admin "npipe/%s" {
		origins localhost
	}
	persist_config off
	auto_https off
}
`, adminPipe)
	cfgJSON := adaptCaddyfile(t, caddyfileText)
	if err := caddy.Load(cfgJSON, false); err != nil {
		t.Fatalf("caddy.Load: %v", err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	client := pipeHTTPClient(adminPipe)
	resp, err := client.Get("http://localhost/config/")
	if err != nil {
		t.Fatalf("GET /config/ over admin pipe: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /config/ status=%d body=%s", resp.StatusCode, string(body))
	}
	if !json.Valid(body) {
		t.Fatalf("GET /config/ returned invalid JSON: %s", string(body))
	}

	// Reload on the same admin pipe must succeed (listener overlap via ref-counting).
	if err := caddy.Load(cfgJSON, true); err != nil {
		t.Fatalf("reload caddy.Load on same admin pipe: %v", err)
	}
	resp2, err := client.Get("http://localhost/config/")
	if err != nil {
		t.Fatalf("GET /config/ after reload: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("GET /config/ after reload status=%d", resp2.StatusCode)
	}

	// Without origins, Caddy v2.11.9 enforces Host checking for non-unix/non-fd
	// networks and puts the percent-encoded pipe path in allowedOrigins. Go's
	// net/http rejects/strips Host headers containing backslashes, so requests
	// fail with 403 unless `origins` is explicitly configured in the admin block.
	defaultHostPipe := uniquePipe("test-admin-host")
	defaultHostCfg := adaptCaddyfile(t, fmt.Sprintf(`{
	admin "npipe/%s"
	persist_config off
	auto_https off
}
`, defaultHostPipe))
	if err := caddy.Load(defaultHostCfg, true); err != nil {
		t.Fatalf("caddy.Load without origins: %v", err)
	}
	hostClient := pipeHTTPClient(defaultHostPipe)
	rejected, err := hostClient.Get("http://localhost/config/")
	if err != nil {
		t.Fatalf("GET /config/ with localhost host: %v", err)
	}
	_, _ = io.ReadAll(rejected.Body)
	_ = rejected.Body.Close()
	if rejected.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without origins for Host=localhost, got %d", rejected.StatusCode)
	}

	req, err := http.NewRequest(http.MethodGet, "http://localhost/config/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = defaultHostPipe + ":0"
	rejectedPipeHost, err := hostClient.Do(req)
	if err != nil {
		t.Fatalf("GET /config/ with pipe host header: %v", err)
	}
	_, _ = io.ReadAll(rejectedPipeHost.Body)
	_ = rejectedPipeHost.Body.Close()
	if rejectedPipeHost.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without origins for raw pipe Host header, got %d", rejectedPipeHost.StatusCode)
	}
}

func TestAdminListenerRejectsInvalidPipeNames(t *testing.T) {
	invalid := []string{
		`npipe/\\remote\pipe\open-compute-admin-1`,
		`npipe/\\.\pipe\docker_engine`,
		`npipe/\\.\pipe\open-compute-admin-1:8080`,
		`npipe/\\.\pipe\open-compute-a\b`,
		`npipe/\\.\pipe\open-compute-`,
	}
	for _, addr := range invalid {
		parsed, err := caddy.ParseNetworkAddress(addr)
		if err != nil {
			// Parse failure counts as rejection.
			continue
		}
		ln, err := parsed.Listen(context.Background(), 0, net.ListenConfig{})
		if err == nil {
			if c, ok := ln.(io.Closer); ok {
				_ = c.Close()
			}
			t.Errorf("Listen(%q) succeeded, want error", addr)
		}
	}
}

func TestReverseProxyOverNamedPipe(t *testing.T) {
	upstreamPipe := uniquePipe("test-upstream")
	upstreamLn, err := AcquireListener(upstreamPipe)
	if err != nil {
		t.Fatalf("AcquireListener: %v", err)
	}
	t.Cleanup(func() { _ = upstreamLn.Close() })

	streamGate := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
		w.Header().Set("X-Seen-Header", r.Header.Get("X-Test"))
		_, _ = io.WriteString(w, "hello-npipe")
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(body)
	})
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: chunk1\n\n")
		flusher.Flush()
		<-streamGate
		_, _ = io.WriteString(w, "data: chunk2\n\n")
		flusher.Flush()
	})
	mux.HandleFunc("/ws", serveWebSocketEcho)

	upstreamServer := &http.Server{Handler: mux}
	go func() { _ = upstreamServer.Serve(upstreamLn) }()
	t.Cleanup(func() { _ = upstreamServer.Close() })

	adminPipe := uniquePipe("test-rp-admin")
	listenAddr := freeTCPAddr(t)
	badPipe := `\\remote\pipe\open-compute-forbidden`
	caddyfileText := fmt.Sprintf(`{
	admin "npipe/%s" {
		origins localhost
	}
	persist_config off
	auto_https off
}

http://%s {
	handle /bad/* {
		reverse_proxy "npipe/%s" {
			transport npipe {
				dial_timeout 1s
			}
		}
	}
	handle {
		reverse_proxy "npipe/%s" {
			flush_interval -1
			header_up Host {http.request.hostport}
			transport npipe {
				dial_timeout 2s
			}
		}
	}
}
`, adminPipe, listenAddr, badPipe, upstreamPipe)

	if err := caddy.Load(adaptCaddyfile(t, caddyfileText), true); err != nil {
		t.Fatalf("caddy.Load reverse_proxy config: %v", err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	client := &http.Client{Timeout: 5 * time.Second}

	// 1. Standard GET with custom header and Host preservation.
	req, err := http.NewRequest(http.MethodGet, "http://"+listenAddr+"/hello", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test", "value-123")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET /hello: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello-npipe" {
		t.Fatalf("GET /hello status=%d body=%q", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Seen-Header") != "value-123" {
		t.Fatalf("unexpected X-Seen-Header: %q", resp.Header.Get("X-Seen-Header"))
	}
	if resp.Header.Get("X-Seen-Host") != listenAddr {
		t.Fatalf("expected Host %q, got %q", listenAddr, resp.Header.Get("X-Seen-Host"))
	}

	// 2. Standard POST body echo.
	postResp, err := client.Post("http://"+listenAddr+"/echo", "application/octet-stream", bytes.NewReader([]byte("payload-bytes")))
	if err != nil {
		t.Fatalf("POST /echo: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusCreated || string(postBody) != "payload-bytes" {
		t.Fatalf("POST /echo status=%d body=%q", postResp.StatusCode, string(postBody))
	}

	// 3. Streaming response arrives before upstream unblocks chunk2.
	streamResp, err := client.Get("http://" + listenAddr + "/stream")
	if err != nil {
		t.Fatalf("GET /stream: %v", err)
	}
	defer streamResp.Body.Close()
	reader := bufio.NewReader(streamResp.Body)
	firstLine, err := reader.ReadString('\n')
	if err != nil || firstLine != "data: chunk1\n" {
		t.Fatalf("stream chunk1=%q err=%v", firstLine, err)
	}
	close(streamGate)
	rest, err := io.ReadAll(reader)
	if err != nil || !strings.Contains(string(rest), "data: chunk2\n") {
		t.Fatalf("stream rest=%q err=%v", string(rest), err)
	}

	// 4. WebSocket upgrade and frame echo through Caddy over the named pipe.
	verifyWebSocketEcho(t, listenAddr)

	// 5. Invalid/remote pipe upstream is rejected (502 Bad Gateway).
	badResp, err := client.Get("http://" + listenAddr + "/bad/test")
	if err != nil {
		t.Fatalf("GET /bad/test: %v", err)
	}
	_, _ = io.ReadAll(badResp.Body)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 for remote pipe upstream, got %d", badResp.StatusCode)
	}
}

func wsAcceptKey(key string) string {
	const guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	sum := sha1.Sum([]byte(key + guid))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func serveWebSocketEcho(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing key", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "no hijack", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", wsAcceptKey(key))
	if err != nil {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}
	header := make([]byte, 2)
	if _, err := io.ReadFull(brw, header); err != nil {
		return
	}
	masked := header[1]&0x80 != 0
	length := int(header[1] & 0x7f)
	if !masked || length >= 126 {
		return
	}
	mask := make([]byte, 4)
	if _, err := io.ReadFull(brw, mask); err != nil {
		return
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(brw, payload); err != nil {
		return
	}
	for i := range payload {
		payload[i] ^= mask[i%4]
	}
	frame := make([]byte, 2+len(payload))
	frame[0] = 0x81 // FIN + text
	frame[1] = byte(len(payload))
	copy(frame[2:], payload)
	_, _ = brw.Write(frame)
	_ = brw.Flush()
}

func verifyWebSocketEcho(t *testing.T, addr string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial ws proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	const clientKey = "dGhlIHNhbXBsZSBub25jZQ=="
	_, err = fmt.Fprintf(conn, "GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", addr, clientKey)
	if err != nil {
		t.Fatalf("write ws upgrade: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read ws upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade status=%d", resp.StatusCode)
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAcceptKey(clientKey) {
		t.Fatalf("unexpected Sec-WebSocket-Accept: %q", resp.Header.Get("Sec-WebSocket-Accept"))
	}

	msg := []byte("ping-over-npipe")
	mask := [4]byte{1, 2, 3, 4}
	frame := make([]byte, 6+len(msg))
	frame[0] = 0x81 // FIN + text
	frame[1] = 0x80 | byte(len(msg))
	copy(frame[2:6], mask[:])
	for i := range msg {
		frame[6+i] = msg[i] ^ mask[i%4]
	}
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write ws frame: %v", err)
	}

	var respHdr [2]byte
	if _, err := io.ReadFull(br, respHdr[:]); err != nil {
		t.Fatalf("read ws echo header: %v", err)
	}
	if respHdr[0] != 0x81 || respHdr[1]&0x80 != 0 {
		t.Fatalf("unexpected ws echo header: %x", respHdr)
	}
	echo := make([]byte, binary.BigEndian.Uint16([]byte{0, respHdr[1]}))
	if _, err := io.ReadFull(br, echo); err != nil {
		t.Fatalf("read ws echo payload: %v", err)
	}
	if string(echo) != string(msg) {
		t.Fatalf("ws echo=%q want %q", string(echo), string(msg))
	}
}

type fakePipeAddr string

func (a fakePipeAddr) Network() string { return Network }
func (a fakePipeAddr) String() string  { return string(a) }

type failingPipeListener struct {
	addr    net.Addr
	trigger <-chan struct{}
	err     error
}

func (l *failingPipeListener) Accept() (net.Conn, error) {
	<-l.trigger
	return nil, l.err
}

func (l *failingPipeListener) Close() error   { return nil }
func (l *failingPipeListener) Addr() net.Addr { return l.addr }

func TestSharedPipeListenerAcceptFailureEvictsAndWakesAllWaiters(t *testing.T) {
	pipePath := uniquePipe("test-accept-fail")
	key := strings.ToLower(pipePath)
	trigger := make(chan struct{})
	errBoom := errors.New("underlying pipe accept failed")
	dead := &sharedPipeListener{
		key: key,
		ln: &failingPipeListener{
			addr:    fakePipeAddr(pipePath),
			trigger: trigger,
			err:     errBoom,
		},
		conns:     make(chan net.Conn),
		closed:    make(chan struct{}),
		closeDone: make(chan struct{}),
		refs:      0,
	}

	pipePoolMu.Lock()
	pipePool[key] = dead
	pipePoolMu.Unlock()
	t.Cleanup(func() { removeFromPool(dead) })

	ln1, err := AcquireListener(pipePath)
	if err != nil {
		t.Fatalf("AcquireListener ln1: %v", err)
	}
	ln2, err := AcquireListener(pipePath)
	if err != nil {
		t.Fatalf("AcquireListener ln2: %v", err)
	}
	go dead.pump()

	errCh1 := make(chan error, 1)
	errCh2 := make(chan error, 1)
	go func() {
		_, err := ln1.Accept()
		errCh1 <- err
	}()
	go func() {
		_, err := ln2.Accept()
		errCh2 <- err
	}()

	close(trigger)

	for name, ch := range map[string]chan error{"ln1": errCh1, "ln2": errCh2} {
		select {
		case err := <-ch:
			if !errors.Is(err, errBoom) {
				t.Fatalf("%s Accept() err = %v, want %v", name, err, errBoom)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s Accept() hung after underlying accept failure", name)
		}
	}

	// Subsequent Accept() on the dead virtual listener must also fail immediately.
	if _, err := ln1.Accept(); !errors.Is(err, errBoom) {
		t.Fatalf("subsequent ln1.Accept() err = %v, want %v", err, errBoom)
	}

	// The dead entry must already be evicted from pipePool.
	pipePoolMu.Lock()
	pooled := pipePool[key]
	pipePoolMu.Unlock()
	if pooled == dead {
		t.Fatalf("dead sharedPipeListener still present in pipePool after accept error")
	}

	// A subsequent AcquireListener must create a fresh working real named-pipe listener.
	fresh, err := AcquireListener(pipePath)
	if err != nil {
		t.Fatalf("AcquireListener fresh after failure: %v", err)
	}
	t.Cleanup(func() { _ = fresh.Close() })

	freshVirtual, ok := fresh.(*virtualPipeListener)
	if !ok {
		t.Fatalf("expected *virtualPipeListener, got %T", fresh)
	}
	if freshVirtual.shared == dead {
		t.Fatalf("AcquireListener returned the dead sharedPipeListener")
	}

	// Closing the old virtual listeners must not evict the fresh pool entry.
	_ = ln1.Close()
	_ = ln2.Close()
	pipePoolMu.Lock()
	stillFresh := pipePool[key]
	pipePoolMu.Unlock()
	if stillFresh != freshVirtual.shared {
		t.Fatalf("closing dead virtual listeners evicted fresh listener from pipePool")
	}

	// Confirm the fresh listener actually accepts a real named-pipe connection.
	accepted := make(chan error, 1)
	go func() {
		conn, err := fresh.Accept()
		if conn != nil {
			_ = conn.Close()
		}
		accepted <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, err := DialContext(ctx, pipePath)
	if err != nil {
		t.Fatalf("DialContext fresh pipe: %v", err)
	}
	_ = client.Close()
	select {
	case err := <-accepted:
		if err != nil {
			t.Fatalf("fresh.Accept() err = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("fresh.Accept() timed out")
	}
}

type closeCountingAcceptErrorListener struct {
	inner      net.Listener
	trigger    <-chan struct{}
	err        error
	closeCount atomic.Int32
}

func (l *closeCountingAcceptErrorListener) Accept() (net.Conn, error) {
	<-l.trigger
	return nil, l.err
}

func (l *closeCountingAcceptErrorListener) Close() error {
	l.closeCount.Add(1)
	return l.inner.Close()
}

func (l *closeCountingAcceptErrorListener) Addr() net.Addr {
	return l.inner.Addr()
}

func TestSharedPipeListenerAcceptFailureReleasesRealPipeBeforeVirtualClose(t *testing.T) {
	pipePath := uniquePipe("test-accept-release")
	key := strings.ToLower(pipePath)

	sddl, err := CurrentUserSDDL()
	if err != nil {
		t.Fatalf("CurrentUserSDDL: %v", err)
	}
	realLn, err := winio.ListenPipe(pipePath, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
		InputBufferSize:    pipeBufferSize,
		OutputBufferSize:   pipeBufferSize,
	})
	if err != nil {
		t.Fatalf("winio.ListenPipe: %v", err)
	}

	trigger := make(chan struct{})
	errBoom := errors.New("injected pipe accept failure")
	wrapped := &closeCountingAcceptErrorListener{
		inner:   realLn,
		trigger: trigger,
		err:     errBoom,
	}
	dead := &sharedPipeListener{
		key:       key,
		ln:        wrapped,
		conns:     make(chan net.Conn),
		closed:    make(chan struct{}),
		closeDone: make(chan struct{}),
		refs:      0,
	}

	pipePoolMu.Lock()
	pipePool[key] = dead
	pipePoolMu.Unlock()
	t.Cleanup(func() {
		dead.closeUnderlying()
		removeFromPool(dead)
	})

	ln1, err := AcquireListener(pipePath)
	if err != nil {
		t.Fatalf("AcquireListener ln1: %v", err)
	}
	t.Cleanup(func() { _ = ln1.Close() })
	ln2, err := AcquireListener(pipePath)
	if err != nil {
		t.Fatalf("AcquireListener ln2: %v", err)
	}
	t.Cleanup(func() { _ = ln2.Close() })
	if dead.refs != 2 {
		t.Fatalf("dead.refs = %d, want 2", dead.refs)
	}

	go dead.pump()

	errCh1 := make(chan error, 1)
	errCh2 := make(chan error, 1)
	go func() {
		_, err := ln1.Accept()
		errCh1 <- err
	}()
	go func() {
		_, err := ln2.Accept()
		errCh2 <- err
	}()

	close(trigger)

	// 1. Both old virtual listeners wake up and return the injected error
	// while still unclosed.
	for name, ch := range map[string]chan error{"ln1": errCh1, "ln2": errCh2} {
		select {
		case err := <-ch:
			if !errors.Is(err, errBoom) {
				t.Fatalf("%s Accept() err = %v, want %v", name, err, errBoom)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s Accept() hung after injected accept failure", name)
		}
	}

	// 2. The wrapped real winio listener was closed exactly once before
	// either virtual listener was closed.
	if got := wrapped.closeCount.Load(); got != 1 {
		t.Fatalf("wrapped.closeCount = %d, want 1", got)
	}

	// 3. AcquireListener immediately succeeds against the real kernel pipe
	// name BEFORE closing either old virtual listener, and serves a real
	// DialContext round-trip.
	fresh, err := AcquireListener(pipePath)
	if err != nil {
		t.Fatalf("AcquireListener fresh before closing old virtual listeners: %v", err)
	}
	t.Cleanup(func() { _ = fresh.Close() })

	roundTrip := func(payload string) {
		t.Helper()
		serverErr := make(chan error, 1)
		go func() {
			conn, err := fresh.Accept()
			if err != nil {
				serverErr <- fmt.Errorf("fresh.Accept: %w", err)
				return
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, len(payload))
			if _, err := io.ReadFull(conn, buf); err != nil {
				serverErr <- fmt.Errorf("server ReadFull: %w", err)
				return
			}
			if _, err := conn.Write(buf); err != nil {
				serverErr <- fmt.Errorf("server Write: %w", err)
				return
			}
			serverErr <- nil
		}()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		client, err := DialContext(ctx, pipePath)
		if err != nil {
			t.Fatalf("DialContext(%q): %v", payload, err)
		}
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(client, payload); err != nil {
			t.Fatalf("client Write(%q): %v", payload, err)
		}
		echo := make([]byte, len(payload))
		if _, err := io.ReadFull(client, echo); err != nil {
			t.Fatalf("client ReadFull(%q): %v", payload, err)
		}
		if string(echo) != payload {
			t.Fatalf("echo = %q, want %q", string(echo), payload)
		}
		select {
		case err := <-serverErr:
			if err != nil {
				t.Fatalf("server round-trip(%q): %v", payload, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("server round-trip(%q) timed out", payload)
		}
	}

	roundTrip("before-virtual-close")

	// 4. Closing both old virtual listeners does not re-close the old real
	// listener or disrupt the new listener.
	_ = ln1.Close()
	_ = ln2.Close()
	if got := wrapped.closeCount.Load(); got != 1 {
		t.Fatalf("wrapped.closeCount after closing old virtual listeners = %d, want 1", got)
	}
	roundTrip("after-virtual-close")
}

type blockingCloseAcceptErrorListener struct {
	inner            net.Listener
	trigger          <-chan struct{}
	err              error
	closeStarted     chan struct{}
	closeStartedOnce sync.Once
	allowClose       <-chan struct{}
	closeCount       atomic.Int32
}

func (l *blockingCloseAcceptErrorListener) Accept() (net.Conn, error) {
	<-l.trigger
	return nil, l.err
}

func (l *blockingCloseAcceptErrorListener) Close() error {
	l.closeCount.Add(1)
	l.closeStartedOnce.Do(func() { close(l.closeStarted) })
	<-l.allowClose
	return l.inner.Close()
}

func (l *blockingCloseAcceptErrorListener) Addr() net.Addr {
	return l.inner.Addr()
}

func TestSharedPipeListenerAcquireWaitsForBlockingCloseOnAcceptFailure(t *testing.T) {
	pipePath := uniquePipe("test-accept-blocking-close")
	key := strings.ToLower(pipePath)

	sddl, err := CurrentUserSDDL()
	if err != nil {
		t.Fatalf("CurrentUserSDDL: %v", err)
	}
	realLn, err := winio.ListenPipe(pipePath, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
		InputBufferSize:    pipeBufferSize,
		OutputBufferSize:   pipeBufferSize,
	})
	if err != nil {
		t.Fatalf("winio.ListenPipe: %v", err)
	}

	trigger := make(chan struct{})
	closeStarted := make(chan struct{})
	allowClose := make(chan struct{})
	var unblockOnce sync.Once
	unblockClose := func() { unblockOnce.Do(func() { close(allowClose) }) }
	defer unblockClose()
	errBoom := errors.New("injected pipe accept failure")

	wrapped := &blockingCloseAcceptErrorListener{
		inner:        realLn,
		trigger:      trigger,
		err:          errBoom,
		closeStarted: closeStarted,
		allowClose:   allowClose,
	}
	dead := &sharedPipeListener{
		key:       key,
		ln:        wrapped,
		conns:     make(chan net.Conn),
		closed:    make(chan struct{}),
		closeDone: make(chan struct{}),
		refs:      0,
	}

	pipePoolMu.Lock()
	pipePool[key] = dead
	pipePoolMu.Unlock()
	t.Cleanup(func() {
		unblockClose()
		dead.closeUnderlying()
		removeFromPool(dead)
	})

	oldLn, err := AcquireListener(pipePath)
	if err != nil {
		t.Fatalf("AcquireListener oldLn: %v", err)
	}
	t.Cleanup(func() { _ = oldLn.Close() })

	go dead.pump()

	oldAcceptErr := make(chan error, 1)
	go func() {
		_, err := oldLn.Accept()
		oldAcceptErr <- err
	}()

	close(trigger)

	// Confirm pump() has entered closeUnderlying() and is blocked while dead
	// remains in pipePool.
	select {
	case <-closeStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for pump() to enter Close()")
	}

	type acquireResult struct {
		ln  net.Listener
		err error
	}
	acqCh := make(chan acquireResult, 1)
	go func() {
		ln, err := AcquireListener(pipePath)
		acqCh <- acquireResult{ln: ln, err: err}
	}()

	// AcquireListener must block while closeUnderlying() is still in progress:
	// it must neither reuse the terminal listener nor race winio.ListenPipe.
	select {
	case res := <-acqCh:
		if res.ln != nil {
			_ = res.ln.Close()
		}
		t.Fatalf("AcquireListener returned early while Close() was blocked: ln=%T err=%v", res.ln, res.err)
	case <-time.After(50 * time.Millisecond):
	}

	unblockClose()

	// The old virtual listener must wake up and return the injected error.
	select {
	case err := <-oldAcceptErr:
		if !errors.Is(err, errBoom) {
			t.Fatalf("oldLn.Accept() err = %v, want %v", err, errBoom)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("oldLn.Accept() hung after Close() unblocked")
	}

	// AcquireListener must now succeed with a brand-new shared listener.
	var res acquireResult
	select {
	case res = <-acqCh:
	case <-time.After(2 * time.Second):
		t.Fatal("AcquireListener hung after Close() unblocked")
	}
	if res.err != nil {
		t.Fatalf("AcquireListener after Close() unblocked: %v", res.err)
	}
	newLn := res.ln
	t.Cleanup(func() { _ = newLn.Close() })

	newVirtual, ok := newLn.(*virtualPipeListener)
	if !ok {
		t.Fatalf("expected *virtualPipeListener, got %T", newLn)
	}
	if newVirtual.shared == dead {
		t.Fatal("AcquireListener returned the dead sharedPipeListener")
	}

	// Confirm a real DialContext echo round-trip succeeds on the new listener.
	const payload = "after-blocking-close"
	serverErr := make(chan error, 1)
	go func() {
		conn, err := newLn.Accept()
		if err != nil {
			serverErr <- fmt.Errorf("newLn.Accept: %w", err)
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, buf); err != nil {
			serverErr <- fmt.Errorf("server ReadFull: %w", err)
			return
		}
		if _, err := conn.Write(buf); err != nil {
			serverErr <- fmt.Errorf("server Write: %w", err)
			return
		}
		serverErr <- nil
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	client, err := DialContext(ctx, pipePath)
	if err != nil {
		t.Fatalf("DialContext new pipe: %v", err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(client, payload); err != nil {
		t.Fatalf("client Write: %v", err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatalf("client ReadFull: %v", err)
	}
	if string(echo) != payload {
		t.Fatalf("echo = %q, want %q", string(echo), payload)
	}
	select {
	case err := <-serverErr:
		if err != nil {
			t.Fatalf("server echo round-trip: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server echo round-trip timed out")
	}

	// Closing the old virtual listener must not re-close the old real listener.
	_ = oldLn.Close()
	if got := wrapped.closeCount.Load(); got != 1 {
		t.Fatalf("wrapped.closeCount = %d, want 1", got)
	}
}
