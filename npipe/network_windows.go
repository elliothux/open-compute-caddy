//go:build windows

package npipe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"golang.org/x/sys/windows"
)

const (
	pipeBufferSize     = 64 * 1024
	defaultDialTimeout = 2 * time.Second
)

func init() {
	caddy.RegisterNetwork(Network, listenNamedPipe)
	caddy.RegisterModule(Transport{})
}

// CurrentUserSDDL returns a protected SDDL granting access solely to the current process user SID.
func CurrentUserSDDL() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("resolve current user token: %w", err)
	}
	sid := user.User.Sid.String()
	return fmt.Sprintf("O:%sD:P(A;;GA;;;%s)", sid, sid), nil
}

// DialContext validates path and connects to the local open-compute named pipe.
func DialContext(ctx context.Context, path string) (net.Conn, error) {
	if err := ValidatePipePath(path); err != nil {
		return nil, err
	}
	return winio.DialPipeContext(ctx, path)
}

type acceptResult struct {
	conn net.Conn
	err  error
}

// sharedPipeListener allows Caddy config reloads to overlap on the same pipe path
// while keeping a single exclusive winio pipe listener open underneath.
type sharedPipeListener struct {
	key    string
	ln     net.Listener
	conns  chan acceptResult
	closed chan struct{}
	refs   int
}

func (s *sharedPipeListener) pump() {
	for {
		conn, err := s.ln.Accept()
		select {
		case s.conns <- acceptResult{conn: conn, err: err}:
		case <-s.closed:
			if conn != nil {
				_ = conn.Close()
			}
			return
		}
		if err != nil {
			return
		}
	}
}

type virtualPipeListener struct {
	shared    *sharedPipeListener
	closed    chan struct{}
	closeOnce sync.Once
}

func (v *virtualPipeListener) Accept() (net.Conn, error) {
	select {
	case <-v.closed:
		return nil, net.ErrClosed
	case res := <-v.shared.conns:
		return res.conn, res.err
	}
}

func (v *virtualPipeListener) Close() error {
	v.closeOnce.Do(func() {
		close(v.closed)
		releaseListener(v.shared)
	})
	return nil
}

func (v *virtualPipeListener) Addr() net.Addr {
	return v.shared.ln.Addr()
}

var (
	pipePoolMu sync.Mutex
	pipePool   = make(map[string]*sharedPipeListener)
)

// AcquireListener opens or reuses a ref-counted restricted Windows named-pipe listener.
func AcquireListener(path string) (net.Listener, error) {
	if err := ValidatePipePath(path); err != nil {
		return nil, err
	}
	key := strings.ToLower(path)

	pipePoolMu.Lock()
	defer pipePoolMu.Unlock()

	if shared, ok := pipePool[key]; ok {
		shared.refs++
		return &virtualPipeListener{shared: shared, closed: make(chan struct{})}, nil
	}

	sddl, err := CurrentUserSDDL()
	if err != nil {
		return nil, err
	}
	ln, err := winio.ListenPipe(path, &winio.PipeConfig{
		SecurityDescriptor: sddl,
		MessageMode:        false,
		InputBufferSize:    pipeBufferSize,
		OutputBufferSize:   pipeBufferSize,
	})
	if err != nil {
		return nil, err
	}
	shared := &sharedPipeListener{
		key:    key,
		ln:     ln,
		conns:  make(chan acceptResult),
		closed: make(chan struct{}),
		refs:   1,
	}
	pipePool[key] = shared
	go shared.pump()
	return &virtualPipeListener{shared: shared, closed: make(chan struct{})}, nil
}

func releaseListener(shared *sharedPipeListener) {
	pipePoolMu.Lock()
	shared.refs--
	shouldClose := shared.refs == 0
	if shouldClose {
		delete(pipePool, shared.key)
	}
	pipePoolMu.Unlock()

	if shouldClose {
		close(shared.closed)
		_ = shared.ln.Close()
	}
}

func listenNamedPipe(_ context.Context, network, host, port string, _ uint, _ net.ListenConfig) (any, error) {
	if network != Network {
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	if port != "" && port != "0" {
		return nil, errors.New("npipe listener address must not specify a port")
	}
	return AcquireListener(host)
}

type pipePathCtxKey struct{}

// Transport is a Caddy reverse_proxy transport that dials validated local Windows named pipes.
type Transport struct {
	DialTimeout caddy.Duration `json:"dial_timeout,omitempty"`

	dialTimeout time.Duration
	transport   *http.Transport
}

// CaddyModule registers the Windows named-pipe reverse_proxy transport.
func (Transport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.reverse_proxy.transport.npipe",
		New: func() caddy.Module { return new(Transport) },
	}
}

// Provision configures the underlying HTTP/1.1 transport for named-pipe upstreams.
func (t *Transport) Provision(caddy.Context) error {
	dialTimeout := time.Duration(t.DialTimeout)
	if dialTimeout < 0 {
		return errors.New("npipe transport dial_timeout must not be negative")
	}
	if dialTimeout == 0 {
		dialTimeout = defaultDialTimeout
	}
	t.dialTimeout = dialTimeout
	t.transport = &http.Transport{
		Proxy:              nil,
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		MaxIdleConns:       100,
		IdleConnTimeout:    90 * time.Second,
		DialContext:        t.dialContext,
	}
	return nil
}

// Cleanup closes idle pooled pipe connections.
func (t *Transport) Cleanup() error {
	if t.transport != nil {
		t.transport.CloseIdleConnections()
	}
	return nil
}

// UnmarshalCaddyfile parses `transport npipe { dial_timeout <duration> }`.
func (t *Transport) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	for d.NextBlock(0) {
		switch d.Val() {
		case "dial_timeout":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("invalid dial_timeout %q: %v", d.Val(), err)
			}
			if d.NextArg() {
				return d.ArgErr()
			}
			t.DialTimeout = caddy.Duration(dur)
		default:
			return d.Errf("unrecognized npipe transport option %q", d.Val())
		}
	}
	return nil
}

// RoundTrip sends an HTTP request to a validated local Windows named-pipe upstream.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	di, ok := reverseproxy.GetDialInfo(req.Context())
	if !ok {
		return nil, errors.New("npipe transport requires reverse_proxy dial info")
	}
	if di.Network != Network {
		return nil, fmt.Errorf("npipe transport does not support network %q", di.Network)
	}
	if di.Port != "" && di.Port != "0" && di.Port != "80" {
		// Caddyfile's parseUpstreamDialAddress appends default port "80" for
		// non-unix/non-fd networks; JSON configs leave it as "0" or "".
		return nil, errors.New("npipe upstream address must not specify a port")
	}
	if err := ValidatePipePath(di.Host); err != nil {
		return nil, err
	}

	// Replace URL.Host with a pipe-specific synthetic authority so net/http
	// accepts the request without backslashes and pools per pipe path.
	// req.Host is preserved untouched for the upstream Host header.
	slug := strings.ToLower(di.Host[len(PipePrefix):])
	outReq := req.Clone(context.WithValue(req.Context(), pipePathCtxKey{}, di.Host))
	outURL := *req.URL
	if outURL.Scheme == "" {
		outURL.Scheme = "http"
	} else if outURL.Scheme != "http" {
		return nil, fmt.Errorf("npipe transport does not support scheme %q", outURL.Scheme)
	}
	outURL.Host = slug + ".npipe.local"
	outReq.URL = &outURL
	return t.transport.RoundTrip(outReq)
}

func (t *Transport) dialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	pipePath, ok := ctx.Value(pipePathCtxKey{}).(string)
	if !ok || pipePath == "" {
		return nil, errors.New("npipe transport missing validated pipe path")
	}
	dialCtx, cancel := context.WithTimeout(ctx, t.dialTimeout)
	defer cancel()
	return DialContext(dialCtx, pipePath)
}

var (
	_ caddy.Provisioner     = (*Transport)(nil)
	_ caddy.CleanerUpper    = (*Transport)(nil)
	_ caddyfile.Unmarshaler = (*Transport)(nil)
	_ http.RoundTripper     = (*Transport)(nil)
)
