#!/bin/sh
# Run on Linux with unprivileged user namespaces (or root/sudo), iproute2, Python 3 and openssl.
set -eu
if [ "${1-}" != --isolated ]; then
    script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
    if [ $# -ge 1 ] && [ -e "$1" ]; then
        bin_abs=$(CDPATH= cd -- "$(dirname -- "$1")" && pwd)/$(basename -- "$1")
        shift
        set -- "$bin_abs" "$@"
    fi
    cd /tmp
    if [ "$(id -u)" -eq 0 ]; then
        exec unshare --mount --net --propagation private sh "$script_dir/dns_reconnect.sh" --isolated "$@"
    fi
    if unshare --user --map-root-user true 2>/dev/null; then
        exec unshare --user --map-root-user --mount --net --propagation private sh "$script_dir/dns_reconnect.sh" --isolated "$@"
    fi
    echo "dns_reconnect.sh: unprivileged user namespaces are restricted on this kernel/AppArmor profile; re-run with sudo." >&2
    exit 1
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
