#!/bin/sh
set -eu
R=/mnt/host/c/Users/lhernandez/Escola/Gaslux/fix-opencode-605-20261225/.witness-investigation
P="$R/root"
ip link set lo up
mount --make-rprivate /
mount -t proc -o nosuid,nodev,noexec,ro proc "$P/proc"
exec env -i PYTHONHOME="$P/usr" LD_LIBRARY_PATH="$P/usr/lib:$P/lib" \
  /lib/ld-musl-x86_64.so.1 "$P/usr/bin/python3.12" "$R/jail.py" "$P"
