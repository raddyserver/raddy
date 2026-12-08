#!/bin/sh
# Run on Linux with unprivileged user namespaces, iproute2, Python 3 and openssl.
set -eu
if [ "${1-}" != --isolated ]; then
    exec unshare --user --map-root-user --mount --net --propagation private sh "$0" --isolated "$@"
fi
shift
ip link set lo up
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
printf 'nameserver 127.0.0.1\n' > "$scratch/resolv.conf"
sed 's/^hosts:.*/hosts: files dns/' /etc/nsswitch.conf > "$scratch/nsswitch.conf"
mount --bind "$scratch/resolv.conf" /etc/resolv.conf
mount --bind "$scratch/nsswitch.conf" /etc/nsswitch.conf
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
python3 -B "$script_dir/dns_reconnect.py" "$@"
