// teraplane-cni is the CNI plugin binary kubelet execs to wire a pod onto the
// Teraplane dataplane (docs/DESIGN-K8S-CNI.md M1a). It is deliberately thin:
// create a veth, move one end into the pod netns with its IP, keep the host
// end in the daemon's netns with the kernel forwarding suppressed, delegate
// IPAM to host-local, then one REST call attaches the host end as an
// ephemeral dataplane port. DEL reverses it.
//
// conflist ("teraplane" type) example:
//
//	{ "cniVersion":"1.0.0", "name":"teraplane",
//	  "plugins":[{ "type":"teraplane",
//	    "socket":"/run/teraplane/api.sock",
//	    "gateway":"169.254.1.1",
//	    "ipam":{ "type":"host-local", "ranges":[[{"subnet":"10.42.0.0/24"}]],
//	             "routes":[{"dst":"0.0.0.0/0"}] } }]}
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
	"github.com/containernetworking/cni/pkg/version"
	"github.com/containernetworking/plugins/pkg/ip"
	"github.com/containernetworking/plugins/pkg/ipam"
	"github.com/containernetworking/plugins/pkg/ns"
	"github.com/vishvananda/netlink"

	"github.com/atoonk/teraplane/api"
	"github.com/atoonk/teraplane/client"
)

type netConf struct {
	types.NetConf
	Socket  string `json:"socket"`  // daemon management socket
	Gateway string `json:"gateway"` // shared link-local pod gateway (default 169.254.1.1)
	MTU     int    `json:"mtu"`
}

const (
	defaultSocket  = "/run/teraplane/api.sock"
	defaultGateway = "169.254.1.1"
	defaultMTU     = 1500
)

func loadConf(bytes []byte) (*netConf, error) {
	c := &netConf{}
	if err := json.Unmarshal(bytes, c); err != nil {
		return nil, fmt.Errorf("parse netconf: %w", err)
	}
	if c.Socket == "" {
		c.Socket = defaultSocket
	}
	if c.Gateway == "" {
		c.Gateway = defaultGateway
	}
	if c.MTU == 0 {
		c.MTU = defaultMTU
	}
	return c, nil
}

// hostIfName is a stable, unique host-veth name derived from the container id
// (K8s pod sandbox id). "tp" + 11 hex chars stays under the 15-char IFNAMSIZ.
func hostIfName(containerID string) string {
	id := containerID
	if len(id) > 11 {
		id = id[:11]
	}
	return "tp" + id
}

func cmdAdd(args *skel.CmdArgs) error {
	conf, err := loadConf(args.StdinData)
	if err != nil {
		return err
	}

	// 1. IPAM: delegate to host-local for the pod IP.
	r, err := ipam.ExecAdd(conf.IPAM.Type, args.StdinData)
	if err != nil {
		return fmt.Errorf("ipam add: %w", err)
	}
	ipamResult, err := current.NewResultFromResult(r)
	if err != nil {
		ipam.ExecDel(conf.IPAM.Type, args.StdinData)
		return err
	}
	if len(ipamResult.IPs) == 0 {
		ipam.ExecDel(conf.IPAM.Type, args.StdinData)
		return fmt.Errorf("ipam returned no IP")
	}
	podIP := ipamResult.IPs[0].Address // net.IPNet
	success := false
	defer func() {
		if !success {
			ipam.ExecDel(conf.IPAM.Type, args.StdinData)
		}
	}()

	// 2. veth: pod end into the pod netns, host end stays here.
	hostName := hostIfName(args.ContainerID)
	gwIP := net.ParseIP(conf.Gateway)
	if gwIP == nil {
		return fmt.Errorf("bad gateway %q", conf.Gateway)
	}
	if err := ns.WithNetNSPath(args.Netns, func(_ ns.NetNS) error {
		la := netlink.NewLinkAttrs()
		la.Name = args.IfName // pod-visible name (eth0)
		la.MTU = conf.MTU
		veth := &netlink.Veth{LinkAttrs: la, PeerName: hostName}
		if err := netlink.LinkAdd(veth); err != nil {
			return fmt.Errorf("veth add: %w", err)
		}
		// move the host end out to the daemon (root/host) netns
		host, err := netlink.LinkByName(hostName)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetNsFd(host, hostNetNSFd()); err != nil {
			return fmt.Errorf("move host veth: %w", err)
		}
		// pod eth0: address, up, default route via the onlink link-local gateway
		pod, err := netlink.LinkByName(args.IfName)
		if err != nil {
			return err
		}
		if err := netlink.LinkSetUp(pod); err != nil {
			return err
		}
		// The pod gets its IP as a /32 (not the IPAM subnet mask): every
		// destination, including other pods in the same podCIDR, must route via
		// the link-local gateway to the dataplane, not be treated as on-link.
		pod32 := &net.IPNet{IP: podIP.IP, Mask: net.CIDRMask(32, 32)}
		if err := netlink.AddrAdd(pod, &netlink.Addr{IPNet: pod32}); err != nil {
			return fmt.Errorf("pod addr: %w", err)
		}
		// gateway is off-subnet (a /32 pod), so add an onlink host route to it first
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: pod.Attrs().Index, Dst: &net.IPNet{IP: gwIP, Mask: net.CIDRMask(32, 32)},
			Scope: netlink.SCOPE_LINK,
		}); err != nil && !os.IsExist(err) {
			return fmt.Errorf("gw route: %w", err)
		}
		if err := ip.AddDefaultRoute(gwIP, pod); err != nil {
			return fmt.Errorf("default route: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}

	// 3. host end: kernel out of the way (the copies must not be forwarded by
	//    the kernel; only teraplane forwards, see DESIGN 5.5).
	if err := prepHostVeth(hostName); err != nil {
		return err
	}

	// 4. attach the host end to the dataplane.
	c := client.New(conf.Socket)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	port, err := c.AttachPort(ctx, hostName, api.PortAttachRequest{
		PodIP:     podIP.IP.String(),
		Gateway:   conf.Gateway,
		NATInside: true,
	})
	if err != nil {
		return fmt.Errorf("dataplane attach: %w", err)
	}

	// 5. offloads. The veth was attached with the offloads the kernel gave it,
	//    which is what the daemon reads when it opens the port. A port that
	//    does not carry them (keepOffloads) needs them off on both ends. No
	//    container of the pod has started yet, so nothing was sent in between.
	if !keepOffloads(port) {
		_ = offloadsOff(hostName)
		_ = ns.WithNetNSPath(args.Netns, func(_ ns.NetNS) error { return offloadsOff(args.IfName) })
	}
	// One offload the port may be unable to take while it carries the rest:
	// what the pod sends that way would be dropped, so a failure here fails
	// the attach.
	if udpSegmentationOff(port) {
		if err := ns.WithNetNSPath(args.Netns, func(_ ns.NetNS) error {
			return featuresOff(args.IfName, func(feature string) bool { return feature == "tx-udp-segmentation" })
		}); err != nil {
			return fmt.Errorf("pod interface offloads: %w", err)
		}
	}

	success = true
	result := &current.Result{
		CNIVersion: current.ImplementedSpecVersion,
		IPs:        ipamResult.IPs,
		Routes:     ipamResult.Routes,
	}
	result.IPs[0].Interface = nil
	return types.PrintResult(result, conf.CNIVersion)
}

func cmdDel(args *skel.CmdArgs) error {
	conf, err := loadConf(args.StdinData)
	if err != nil {
		return err
	}
	// detach the host port from the dataplane (best-effort), free the IP,
	// delete the veth. Idempotent: a repeated DEL must succeed.
	hostName := hostIfName(args.ContainerID)
	c := client.New(conf.Socket)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = c.DetachPort(ctx, hostName) // ignore: may already be gone
	if l, err := netlink.LinkByName(hostName); err == nil {
		_ = netlink.LinkDel(l)
	}
	if args.Netns != "" {
		_ = ns.WithNetNSPath(args.Netns, func(_ ns.NetNS) error {
			if l, err := netlink.LinkByName(args.IfName); err == nil {
				_ = netlink.LinkDel(l)
			}
			return nil
		})
	}
	return ipam.ExecDel(conf.IPAM.Type, args.StdinData)
}

func cmdCheck(args *skel.CmdArgs) error { return nil }

func main() {
	skel.PluginMainFuncs(skel.CNIFuncs{Add: cmdAdd, Del: cmdDel, Check: cmdCheck},
		version.All, "teraplane-cni")
}

// hostNetNSFd returns an fd for the daemon's (the CNI process's original)
// network namespace, so the host veth end can be moved back to it from inside
// the pod netns.
func hostNetNSFd() int {
	// The plugin binary is exec'd by kubelet in the host netns; capture it
	// once at package start before any WithNetNSPath switches away.
	return int(hostNS.Fd())
}

var hostNS ns.NetNS

func init() {
	runtime.LockOSThread()
	var err error
	hostNS, err = ns.GetCurrentNS()
	if err != nil {
		fmt.Fprintf(os.Stderr, "teraplane-cni: get host netns: %v\n", err)
		os.Exit(1)
	}
}
