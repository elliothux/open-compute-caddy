//go:build windows

package provider

import (
	"context"
	"net"

	"open-compute.dev/caddy/npipe"
)

func validateSocket(socket string) error {
	return npipe.ValidatePipePath(socket)
}

func dialSocket(ctx context.Context, socket string) (net.Conn, error) {
	return npipe.DialContext(ctx, socket)
}
