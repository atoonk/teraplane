package server

import (
	"net/http"
	"time"

	"github.com/atoonk/teraplane/api"
)

// gatherWireguard returns the state of every `driver wireguard` interface: a
// static WireGuard endpoint terminated in the dataplane. Empty when none is
// configured. Shared by GET /v1/state/wireguard and the CLI. No key material
// ever appears here: nodes and peers are identified by PUBLIC keys.
func (s *Server) gatherWireguard() api.WireguardStateList {
	out := api.WireguardStateList{}
	for _, w := range s.engine.WireguardStates() {
		e := api.WireguardState{
			Interface: w.Interface, PublicKey: w.PublicKey,
			ListenPort: w.ListenPort, LastError: w.LastError,
			RxPackets: w.RxPackets, RxBytes: w.RxBytes,
			TxPackets: w.TxPackets, TxBytes: w.TxBytes,
			TxDrops: w.TxDrops, TxUndeliverable: w.TxUndeliverable,
			RxDrops: w.RxDrops, TxQueued: w.TxQueued, RxQueued: w.RxQueued,
			OuterRx: w.OuterRx, OuterRxDrops: w.OuterRxDrops,
			OuterTx: w.OuterTx, OuterTxErrs: w.OuterTxErrs,
			OuterRxShards:     w.OuterRxShards,
			FastPathDecrypted: w.FastPathDecrypted, FastPathPunted: w.FastPathPunted,
			FastPathFailed: w.FastPathFailed, FastPathReplayed: w.FastPathReplayed,
			FastPathUnallowed:   w.FastPathUnallowed,
			TxFastPathEncrypted: w.TxFastPathEncrypted, TxFastPathPunted: w.TxFastPathPunted,
			TxFastPathNoRoute: w.TxFastPathNoRoute, TxFastPathNoSession: w.TxFastPathNoSession,
			TxFastPathNonceExhausted: w.TxFastPathNonceExhausted,
			TxFastPathSendErr:        w.TxFastPathSendErr,
			TxFastPathNoDevice:       w.TxFastPathNoDevice,
		}
		if w.ListenAddress.IsValid() {
			e.ListenAddress = w.ListenAddress.String()
		}
		if w.ListenAddress6.IsValid() {
			e.ListenAddress6 = w.ListenAddress6.String()
		}
		for _, p := range w.Peers {
			pi := api.WireguardPeer{
				Name: p.Name, PublicKey: p.PublicKey,
				RxBytes: p.RxBytes, TxBytes: p.TxBytes,
				PersistentKeepalive: p.PersistentKeepalive,
			}
			if p.Endpoint.IsValid() {
				pi.Endpoint = p.Endpoint.String()
			}
			if !p.LastHandshake.IsZero() {
				pi.LastHandshake = p.LastHandshake.UTC().Format(time.RFC3339)
			}
			for _, a := range p.AllowedIPs {
				pi.AllowedIPs = append(pi.AllowedIPs, a.String())
			}
			e.Peers = append(e.Peers, pi)
		}
		out.Interfaces = append(out.Interfaces, e)
	}
	return out
}

// GET /v1/state/wireguard: wireguard interfaces, their peers, handshakes and
// counters.
func (s *Server) stateWireguard(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherWireguard())
}
