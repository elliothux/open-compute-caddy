// Package npipe provides validated Windows named-pipe support for Caddy
// listeners, reverse-proxy upstreams, and the open-compute DNS-01 provider.
package npipe

import (
	"errors"
	"strings"
)

const (
	// Network is the Caddy network name registered on Windows for restricted local named pipes.
	Network = "npipe"

	// PipePrefix is the mandatory case-insensitive prefix for open-compute local named pipes.
	PipePrefix = `\\.\pipe\open-compute-`

	// MaxPipePathLen is the maximum length of a Windows named-pipe path.
	MaxPipePathLen = 256
)

var errInvalidPipePath = errors.New("open-compute named pipe path is invalid")

// ValidatePipePath checks that path is a single-segment local Windows named pipe
// under \\.\pipe\open-compute- with a non-empty ASCII slug ([A-Za-z0-9][A-Za-z0-9_-]*).
func ValidatePipePath(path string) error {
	if len(path) <= len(PipePrefix) || len(path) > MaxPipePathLen {
		return errInvalidPipePath
	}
	if strings.ContainsRune(path, '\x00') {
		return errInvalidPipePath
	}
	if !strings.HasPrefix(strings.ToLower(path), PipePrefix) {
		return errInvalidPipePath
	}
	slug := path[len(PipePrefix):]
	for i := 0; i < len(slug); i++ {
		c := slug[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return errInvalidPipePath
			}
			continue
		}
		if !isAlphaNum && c != '-' && c != '_' {
			return errInvalidPipePath
		}
	}
	return nil
}
