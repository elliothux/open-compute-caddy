//go:build windows

package provider

import (
	"context"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/libdns/libdns"
)

func TestProvisionAndDialRejectInvalidPipePaths(t *testing.T) {
	invalid := []string{
		"",
		`\\.\pipe\docker_engine`,
		`\\.\pipe\open-compute-`,
		`\\.\pipe\open-compute-a\b`,
		`\\.\pipe\open-compute-a/b`,
		`\\.\pipe\open-compute-a..b`,
		`\\remote\pipe\open-compute-dns-1`,
		`\\?\pipe\open-compute-dns-1`,
		"\\\\.\\pipe\\open-compute-dns\x00x",
		`C:\temp\provider.sock`,
		`/tmp/provider.sock`,
	}
	for _, socket := range invalid {
		p := &Provider{Socket: socket}
		if err := p.Provision(caddy.Context{}); err == nil {
			t.Errorf("Provision(%q) succeeded, want error", socket)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := p.AppendRecords(ctx, "example.com.", []libdns.Record{
			libdns.TXT{Name: "_acme-challenge", Text: "token-1"},
		})
		cancel()
		if err == nil {
			t.Errorf("AppendRecords(%q) succeeded, want error", socket)
		}
	}
}
