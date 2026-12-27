#!/bin/sh
# Stop this orchestrator once the full sweep (tmux session "sweep", infra/remote/full.sh) has
# ended, so nothing runs while the results wait on its disk. Shutdown behaviour is "stop":
# the disk and results stay; infra/watch.sh starts it again, copies the results, destroys all.
while tmux has-session -t sweep 2>/dev/null; do sleep 60; done
echo "$(date -u +%FT%TZ) sweep ended; stopping in 2 min" >> ~/authpq/results/ec2/stop.log
sleep 120
sudo shutdown -h now
