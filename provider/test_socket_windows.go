//go:build windows

package provider

import (
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"testing"

	"open-compute.dev/caddy/npipe"
)

var testPipeCounter atomic.Uint64

func listenTestSocket(t *testing.T) (string, net.Listener) {
	t.Helper()
	socket := fmt.Sprintf(`\\.\pipe\open-compute-test-dns-%d-%d`, os.Getpid(), testPipeCounter.Add(1))
	listener, err := npipe.AcquireListener(socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return socket, listener
}
