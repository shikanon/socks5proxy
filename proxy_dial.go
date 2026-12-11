package socks5proxy

import (
	"context"
	"net"
	"time"
)

// NewProxyDialer exposes the existing proxy
// handshake to clients that already have a local transport, such as Android VPN.
// The wire protocol uses obfuscation. Applications should still use TLS.
func NewProxyDialer(remote, obfs, password string, options ProxyOptions) (func(context.Context, string) (net.Conn, error), error) {
	options, err := options.normalized()
	if err != nil {
		return nil, err
	}
	if err := validateProxyAddress(remote); err != nil {
		return nil, err
	}
	auth, err := CreateAuth(obfs, password)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, options.HandshakeTimeout)
		defer cancel()
		conn, err := dialDestination(ctx, address, remote, auth, options)
		if err == nil {
			conn.SetDeadline(time.Time{})
		}
		return conn, err
	}, nil
}
