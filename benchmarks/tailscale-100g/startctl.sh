#!/usr/bin/env bash
# Runs ON the client box (fleet-up.sh copies it over). Fresh localcontrol every
# run: a stale node table leaves a duplicate router registration and the route
# approval lands on the dead one (seen on this rig; ash rig said the same).
#
# setsid from a script FILE survives the ssh session (nohup-in-command-string
# dies with it). And the old localcontrol catches SIGTERM and cleans up slowly;
# starting the new one while the ports are still held leaves a ZOMBIE serving
# the admin port -- approvals then land on its stale node table and every
# client silently drops the benchmark load as disallowed-source. So: escalate
# to KILL, wait for the ports to actually free, verify the survivor is new.
set -u
HOST=$1 PORT=$2 ADMIN=$3
OLD=$(pgrep -x localcontrol || true)
pkill -x localcontrol 2>/dev/null
for i in $(seq 1 20); do pgrep -x localcontrol >/dev/null || break; sleep 0.5; done
pgrep -x localcontrol >/dev/null && { pkill -9 -x localcontrol; sleep 1; }
for i in $(seq 1 20); do
  ss -ltn 2>/dev/null | grep -qE ":($PORT|$ADMIN) " || break
  sleep 0.5
done
if ss -ltn 2>/dev/null | grep -qE ":($PORT|$ADMIN) "; then
  echo "FAILED: ports $PORT/$ADMIN still held after kill"; exit 1
fi
setsid /tmp/localcontrol -host "$HOST" -port "$PORT" -admin "127.0.0.1:$ADMIN" \
  >/tmp/ctl-$$.log 2>&1 </dev/null &
sleep 4
NEW=$(pgrep -x localcontrol || true)
if [ -z "$NEW" ] || [ "$NEW" = "$OLD" ]; then
  echo "FAILED: localcontrol did not restart (old=$OLD new=$NEW)"; tail -3 /tmp/ctl-*.log; exit 1
fi
echo "localcontrol pid $NEW"
