#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Chase Fiore
#
# Runs crates/anyway-dns/tests/driver_two_interfaces.rs in network
# namespaces of the script's own: a computer with an interface in each of
# two networks, and a device in each. Documentation addresses (RFC 5737);
# multicast DNS's own group and port, which nothing real can hear there.
# The namespaces go when the script ends.
#
#   scripts/two-interfaces.sh           build, then run
#   scripts/two-interfaces.sh --sudo    the namespaces made by sudo, and run
#                                       again beside a real avahi-daemon and
#                                       a real systemd-resolved, each if it
#                                       is installed
set -eu

if [ "${1:-}" = --inside ]; then
    binary=$2
    beside=$3
    mount -t sysfs sysfs /sys
    mount -t tmpfs tmpfs /run
    peers=
    trap 'kill $peers 2>/dev/null || true' EXIT
    peer() {
        unshare -nm sh -c 'mount -t sysfs sysfs /sys; exec sleep 3600' &
        peer=$!
        peers="$peers $peer"
        tries=0
        until [ "$(readlink "/proc/$peer/ns/net")" != "$(readlink /proc/self/ns/net)" ]; do
            tries=$((tries + 1))
            [ "$tries" -lt 100 ] || {
                echo "two-interfaces: no namespace for a device" >&2
                exit 1
            }
            sleep 0.05
        done
    }
    peer
    a=$peer
    peer
    b=$peer
    ip link set lo up
    ip link add net-a type veth peer name far netns "$a"
    ip link add net-b type veth peer name far netns "$b"
    ip addr add 198.51.100.2/24 dev net-a
    ip addr add 203.0.113.2/24 dev net-b
    ip link set net-a up
    ip link set net-b up
    nsenter -t "$a" -n sh -c 'ip addr add 198.51.100.1/24 dev far; ip link set far up; ip link set lo up'
    nsenter -t "$b" -n sh -c 'ip addr add 203.0.113.1/24 dev far; ip link set far up; ip link set lo up'
    command=
    case $beside in
    avahi)
        hostname beside
        printf '[server]\nenable-dbus=no\nuse-ipv6=no\n' >/run/avahi.conf
        command='exec avahi-daemon -f /run/avahi.conf --no-chroot'
        ;;
    resolved)
        hostname beside
        mkdir -p /run/systemd/resolved.conf.d
        printf '[Resolve]\nMulticastDNS=yes\nLLMNR=no\nDNSStubListener=no\n' \
            >/run/systemd/resolved.conf.d/mdns.conf
        command='exec /usr/lib/systemd/systemd-resolved'
        ;;
    esac
    echo "== beside: $beside"
    ANYWAY_STREAM_MDNS_TWO_INTERFACES="$a,$b" ANYWAY_STREAM_MDNS_BESIDE="$command" \
        "$binary" --ignored --nocapture --test-threads=1 --skip second_program
    exit $?
fi

cd "$(dirname "$0")/.."
binary=$(cargo test -p anyway-dns --features std --test driver_two_interfaces --no-run \
    --message-format=json 2>/dev/null |
    sed -n 's/.*"executable":"\([^"]*driver_two_interfaces-[^"]*\)".*/\1/p' | tail -n 1)
[ -x "$binary" ] || {
    echo "two-interfaces: the test did not build" >&2
    cargo test -p anyway-dns --features std --test driver_two_interfaces --no-run >&2 || true
    exit 1
}
if [ "${1:-}" != --sudo ]; then
    exec unshare -Urnm sh "$0" --inside "$binary" nothing
fi
failed=0
for beside in nothing avahi resolved; do
    case $beside in
    avahi) command -v avahi-daemon >/dev/null || { echo "no avahi-daemon: skipped"; continue; } ;;
    resolved) [ -x /usr/lib/systemd/systemd-resolved ] || { echo "no systemd-resolved: skipped"; continue; } ;;
    esac
    sudo env "PATH=$PATH:/usr/sbin" unshare -nmu sh "$0" --inside "$binary" "$beside" || failed=1
done
exit "$failed"
