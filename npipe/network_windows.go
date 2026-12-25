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
	pipeBufferSize       = 64 * 1024
	defaultDialTimeout   = 2 * time.Second
	pipeCloseWaitTimeout = 5 * time.Second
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

// sharedPipeListener allows Caddy config reloads to overlap on the same pipe path
// while keeping a single exclusive winio pipe listener open underneath.
type sharedPipeListener struct {
	key         string
	ln          net.Listener
	conns       chan net.Conn
	closed      chan struct{}
	closeDone   chan struct{}
	closeLnOnce sync.Once
	refs        int
	closing     bool
	errMu       sync.Mutex
	termErr     error
}

func (s *sharedPipeListener) closeUnderlying() {
	s.closeLnOnce.Do(func() {
		defer close(s.closeDone)
		_ = s.ln.Close()
	})
}

func (s *sharedPipeListener) terminalErr() error {
	s.errMu.Lock()
	err := s.termErr
	s.errMu.Unlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (s *sharedPipeListener) pump() {
	defer close(s.conns)
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			s.errMu.Lock()
			s.termErr = err
			s.errMu.Unlock()
			markClosing(s)
			s.closeUnderlying()
			removeFromPool(s)
			return
		}
		select {
		case s.conns <- conn:
		case <-s.closed:
			_ = conn.Close()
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
	case conn, ok := <-v.shared.conns:
		if !ok {
			return nil, v.shared.terminalErr()
		}
		return conn, nil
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
	deadline := time.Now().Add(pipeCloseWaitTimeout)

	for {
		pipePoolMu.Lock()
		if shared, ok := pipePool[key]; ok {
			if !shared.closing {
				shared.refs++
				pipePoolMu.Unlock()
				return &virtualPipeListener{shared: shared, closed: make(chan struct{})}, nil
			}
			select {
			case <-shared.closeDone:
				if pipePool[key] == shared {
					delete(pipePool, key)
				}
			default:
				waitCh := shared.closeDone
				pipePoolMu.Unlock()
				remaining := time.Until(deadline)
				if remaining <= 0 {
					return nil, fmt.Errorf("timed out waiting for closing named pipe listener %q", path)
				}
				timer := time.NewTimer(remaining)
				select {
				case <-waitCh:
					timer.Stop()
					continue
				case <-timer.C:
					return nil, fmt.Errorf("timed out waiting for closing named pipe listener %q", path)
				}
			}
		}

		sddl, err := CurrentUserSDDL()
		if err != nil {
			pipePoolMu.Unlock()
			return nil, err
		}
		ln, err := winio.ListenPipe(path, &winio.PipeConfig{
			SecurityDescriptor: sddl,
			MessageMode:        false,
			InputBufferSize:    pipeBufferSize,
			OutputBufferSize:   pipeBufferSize,
		})
		if err != nil {
			pipePoolMu.Unlock()
			return nil, err
		}
		shared := &sharedPipeListener{
			key:       key,
			ln:        ln,
			conns:     make(chan net.Conn),
			closed:    make(chan struct{}),
			closeDone: make(chan struct{}),
			refs:      1,
		}
		pipePool[key] = shared
		pipePoolMu.Unlock()
		go shared.pump()
		return &virtualPipeListener{shared: shared, closed: make(chan struct{})}, nil
	}
}

func markClosing(shared *sharedPipeListener) {
	pipePoolMu.Lock()
	shared.closing = true
	pipePoolMu.Unlock()
}

func removeFromPool(shared *sharedPipeListener) {
	pipePoolMu.Lock()
	if pipePool[shared.key] == shared {
		delete(pipePool, shared.key)
	}
	pipePoolMu.Unlock()
}

func releaseListener(shared *sharedPipeListener) {
	pipePoolMu.Lock()
	shared.refs--
	shouldClose := shared.refs == 0
	if shouldClose {
		shared.closing = true
	}
	pipePoolMu.Unlock()

	if shouldClose {
		close(shared.closed)
		shared.closeUnderlying()
		removeFromPool(shared)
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
