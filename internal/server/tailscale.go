package server

import (
	"net/http"

	"github.com/atoonk/teraplane/api"
)

// gatherTailscale returns the state of every `driver tailscale` interface: a
// tailnet node whose WireGuard is terminated in the dataplane. Empty when no
// such interface is configured. Shared by GET /v1/state/tailscale and the CLI.
func (s *Server) gatherTailscale() api.TailscaleStateList {
	out := api.TailscaleStateList{}
	for _, t := range s.engine.TailscaleStates() {
		e := api.TailscaleState{
			Interface: t.Interface, Hostname: t.Hostname, Self: t.Self,
			Online: t.Online, AdvertiseExitNode: t.AdvertiseExitNode, Ephemeral: t.Ephemeral,
			StateDir: t.StateDir, LastError: t.LastError,
			RxPackets: t.RxPackets, RxBytes: t.RxBytes,
			TxPackets: t.TxPackets, TxBytes: t.TxBytes,
			TxDrops: t.TxDrops, TxUndeliverable: t.TxUndeliverable, TxQueued: t.TxQueued,
			RxDrops: t.RxDrops, RxQueued: t.RxQueued,
			Transport: t.Transport, OuterRx: t.OuterRx, OuterRxDrops: t.OuterRxDrops,
			OuterRxShards:     t.OuterRxShards,
			FastPathDecrypted: t.FastPathDecrypted, FastPathPunted: t.FastPathPunted, FastPathFailed: t.FastPathFailed,
			FastPathReplayed:         t.FastPathReplayed,
			FastPathUnallowed:        t.FastPathUnallowed,
			TxFastPathEncrypted:      t.TxFastPathEncrypted,
			TxFastPathPunted:         t.TxFastPathPunted,
			TxFastPathNoRoute:        t.TxFastPathNoRoute,
			TxFastPathNoSession:      t.TxFastPathNoSession,
			TxFastPathNonceExhausted: t.TxFastPathNonceExhausted,
			TxFastPathSendErr:        t.TxFastPathSendErr,
			TxFastPathNoDevice:       t.TxFastPathNoDevice,
			OuterTx:                  t.OuterTx, OuterTxErrs: t.OuterTxErrs,
			OuterTxRefClosed: t.OuterTxRefClosed,
			OuterTxRefGeneve: t.OuterTxRefGeneve,
			OuterTxRefFamily: t.OuterTxRefFamily,
		}
		for _, a := range t.Addresses {
			e.Addresses = append(e.Addresses, a.String())
		}
		for _, a := range t.AdvertiseRoutes {
			e.AdvertiseRoutes = append(e.AdvertiseRoutes, a.String())
		}
		for _, p := range t.Peers {
			pi := api.TailscalePeer{
				Name: p.Name, Online: p.Online, ExitNodeOption: p.ExitNodeOption,
				Routes: p.Routes,
			}
			for _, a := range p.Addrs {
				pi.Addresses = append(pi.Addresses, a.String())
			}
			e.Peers = append(e.Peers, pi)
		}
		out.Interfaces = append(out.Interfaces, e)
	}
	return out
}

// GET /v1/state/tailscale: tailnet nodes, their learned addresses, and peers.
func (s *Server) stateTailscale(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, s.gatherTailscale())
}
