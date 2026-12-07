#!/usr/bin/env sh
# RIB provisioning over the management socket, with nothing but curl. This is
# all an external control-plane program (a BGP speaker, a health checker) has to
# do to program the dataplane, and none of it touches the config file.
#
#   SOCK=/run/teraplane/api.sock sh simple.sh
set -e
SOCK="${SOCK:-/run/teraplane/api.sock}"
api() { curl -s --unix-socket "$SOCK" -H 'Content-Type: application/json' "$@"; }

# 1. register an ephemeral route source (distance 20 ~ eBGP; add
#    "ttlSeconds": 30 to hold a lease that auto-withdraws if you stop refreshing)
api -X PUT http://teraplane/v1/rib/sources/my-agent -d '{"distance": 20}'
echo

# 2. announce two routes (add or replace). Repeat any time to update; use
#    /routes:sync instead to declare the full set and drop anything else.
api -X POST http://teraplane/v1/rib/sources/my-agent/routes -d '{
  "routes": [
    {"prefix": "10.9.0.0/16",  "nextHop": "192.168.1.10"},
    {"prefix": "10.20.0.0/16", "nextHop": "192.168.2.10"}
  ]
}'
echo
echo "# announced two routes -- see them with: teractl show rib"

sleep 2

# 3. withdraw ONE route. The prefix slash must be percent-encoded:
#    10.9.0.0/16  ->  10.9.0.0%2F16   (an un-encoded slash 404s)
api -X DELETE http://teraplane/v1/rib/sources/my-agent/routes/main/10.9.0.0%2F16
echo
echo "# withdrew 10.9.0.0/16 -- 10.20.0.0/16 is still active"

sleep 2

# 4. withdraw EVERYTHING by deleting the source (also drops its lease)
api -X DELETE http://teraplane/v1/rib/sources/my-agent
echo
echo "# withdrew all -- source removed"
