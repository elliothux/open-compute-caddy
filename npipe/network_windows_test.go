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
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
