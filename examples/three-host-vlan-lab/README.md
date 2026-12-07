# Three-host tagged routing, NAT, and ACL lab

This lab uses `eno2` exclusively for dataplane traffic. Management remains on the
separate interface and is never reconfigured by these files.

| Role | Management address | Dataplane attachment | Test address |
| --- | --- | --- | --- |
| Sender | `192.0.2.17` | VLAN 2131 on `eno2` | `198.18.131.2/24` |
| Teraplane | `192.0.2.3` | VLANs 2131 and 2154 on `eno2` | `.131.1/24`, `.154.1/24` |
| Receiver | `192.0.2.9` | VLAN 2154 on `eno2` | `198.18.154.2/24` |

The `198.18.0.0/15` benchmarking range avoids the older `10/8` and RFC 1918
routes already present on these hosts.

## Bring up the endpoints

Copy `endpoint.sh` to `/tmp` on each endpoint, then run `sender` on `.217` and
`receiver` on `.209`. The script verifies that its VLAN device has the expected
802.1Q ID before changing it. It adds only the test address and route.

## Run Teraplane

Start with `routing.conf` for the pinned one-queue/one-core baseline, then use
`routing-4q.conf` for the four-queue/four-physical-core forwarding trial. Prepare
the endpoint queues for the latter with `TERAPLANE_LAB_QUEUES=4 endpoint.sh ...`.
After plain routed ICMP and UDP pass, load `nat-acl.conf`, validate it, and commit
it. The final NAT/ACL config also uses four queues pinned to logical CPUs 2-5,
which are distinct physical cores on this host. The final policy permits inside-originated
ICMP echo and UDP destination port 9000. Outside ACL evaluation occurs before
reverse NAT, so replies addressed to the NAT IP are admitted to the NAT session
lookup; that stateful lookup rejects packets without a live mapping. All policy
decisions are counted.

WireBlast must bind the physical `eno2` device and generate the VLAN tag itself.
Tagged minimum-size Ethernet frames are 68 bytes:

```bash
# receiver (.209), start first
sudo wireblast --no-tui -i eno2 --mode receive \
  --rx-mode udp-port --rx-port 9000 -d 20s -y

# sender (.217)
sudo wireblast --no-tui -i eno2 --mode udp --vlan 2131 \
  --src-ip 198.18.131.2 --dst-ip 198.18.154.2 \
  --dst-mac 3c:ec:ef:b4:c4:3e --src-port 12000 --dst-port 9000 \
  --flows 1 --packet-size 68 --pps 100k -d 10s -y
```

Compare WireBlast's packet totals with the deltas for `eno2.2131` RX and
`eno2.2154` TX from `teractl -json show interfaces`.

## Optional WireBlast adaptive TX backoff

WireBlast v0.4.1's fixed 50-microsecond sleep after a zero-packet TX submission
limited these X550 hosts to about 8.6 Mpps. Upstream WireBlast v0.4.2 now
contains the adaptive TX-stall fix. Prefer the official v0.4.2 archive for new
runs; the historical v0.4.1 patch is kept as `wireblast-adaptive-tx-backoff.patch`.
Apply that patch only when reproducing the older checkout:

```bash
git apply /path/to/wireblast-adaptive-tx-backoff.patch
go test ./...
go build ./cmd/wireblast
```

The patch starts timing only on the first zero-send, yields on transient ring
pressure, and uses a timer only after 1 ms of consecutive zero-sends. Successful
batches do not read the clock. See `RESULTS.md` for the version comparison,
13.42 Mpps result, forced-stall CPU check, and the Teraplane/NIC counter
reconciliation.
