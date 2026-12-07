# Shared plumbing for the tailscale-100g benchmark. Sourced, not executed.
#
# Every host and credential comes from the environment (see rig.env.example);
# nothing rig-specific is committed. The single definition here is deliberate:
# no script in this directory may re-embed an ssh line of its own.
set -u
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="${WORK:-$HERE/work}"
mkdir -p "$WORK" "$HERE/results"

require_env() {
	local missing=""
	for v in RIG_ROUTER RIG_ORIGIN RIG_CLIENTS RIG_PASS RIG_ROUTER_MAC; do
		[ -n "${!v:-}" ] || missing="$missing $v"
	done
	if [ -n "$missing" ]; then
		echo "FATAL: unset:$missing"
		echo "  cp $HERE/rig.env.example $HERE/rig.env; fill it in; then:  . $HERE/rig.env"
		exit 2
	fi
}
require_env

# Rig shape (not secrets): overridable, defaulting to the reference rig.
RIG_NIC=${RIG_NIC:-eno2}
RIG_QUEUES=${RIG_QUEUES:-48}
RIG_VLAN=${RIG_VLAN:-2043}
RIG_WG_PORT=${RIG_WG_PORT:-42101}
RIG_CONTROL_PORT=${RIG_CONTROL_PORT:-34100}
RIG_ADMIN_PORT=${RIG_ADMIN_PORT:-9911}
RIG_STEER_QUEUE=${RIG_STEER_QUEUE:-47}
RIG_TRANSPORT_IP=${RIG_TRANSPORT_IP:-192.168.43.1}
RIG_CLIENT_TRANSPORT_IP=${RIG_CLIENT_TRANSPORT_IP:-192.168.43.3}
RIG_ORIGIN_SINK_IP=${RIG_ORIGIN_SINK_IP:-10.77.0.10}
RIG_SUBNET=${RIG_SUBNET:-10.77.0.0/16}
RIG_INNER_DST=${RIG_INNER_DST:-100.64.0.2}

_SSHOPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PubkeyAuthentication=no -o PreferredAuthentications=password -o ConnectTimeout=25"
S_router() { timeout "${SSH_TIMEOUT:-200}" sshpass -p "$RIG_PASS" ssh -n $_SSHOPTS "ubuntu@$RIG_ROUTER" "$1" 2>&1 | grep -v Warning; return 0; }
S_origin() { timeout "${SSH_TIMEOUT:-200}" sshpass -p "$RIG_PASS" ssh -n $_SSHOPTS "ubuntu@$RIG_ORIGIN" "$1" 2>&1 | grep -v Warning; return 0; }
S_client() { timeout "${SSH_TIMEOUT:-300}" sshpass -p "$RIG_PASS" ssh -n $_SSHOPTS "ubuntu@$RIG_CLIENTS" "$1" 2>&1 | grep -v Warning; return 0; }
scp_to() { # scp_to <host> <local> <remote-path>
	timeout 120 sshpass -p "$RIG_PASS" scp $_SSHOPTS "$2" "ubuntu@$1:$3" 2>/dev/null
}
scp_from() { # scp_from <host> <remote-path> <local>
	timeout 120 sshpass -p "$RIG_PASS" scp $_SSHOPTS "ubuntu@$1:$2" "$3" 2>/dev/null
}
