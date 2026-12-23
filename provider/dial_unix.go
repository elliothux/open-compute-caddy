//go:build !windows

package provider

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
)

func validateSocket(socket string) error {
	if !filepath.IsAbs(socket) || strings.ContainsRune(socket, '\x00') {
		return errors.New("open-compute challenge socket path is invalid")
	}
	return nil
}

func dialSocket(ctx context.Context, socket string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, "unix", socket)
}
