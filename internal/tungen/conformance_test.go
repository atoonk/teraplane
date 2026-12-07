package tungen

import "github.com/tailscale/wireguard-go/tun"

var _ tun.Device = (*Device)(nil)
