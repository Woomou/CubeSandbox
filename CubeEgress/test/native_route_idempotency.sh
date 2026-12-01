#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT
# Load definitions only; never execute real firewall or routing commands.
sed '/^main "\$@"$/d' "$root/CubeEgress/scripts/cube-proxy-iptables-init.sh" > "$temporary/functions.sh"
export CUBE_SANDBOX_NETWORK_CIDR=172.16.0.0/24
source "$temporary/functions.sh"
ip() {
 case "$*" in
 'rule show') printf '100: from all iif cube-dev ipproto tcp dport 80 lookup 100\n101: from all iif cube-dev ipproto tcp dport 443 lookup 100\n';;
 'route show table 100') printf '%s\n' "$fixture";;
 'route add local 0.0.0.0/0 dev lo table 100') printf 'add\n' >> "$temporary/adds";;
 *) echo "unexpected native command: $*" >&2;return 1;;
 esac
}
for fixture in 'local default dev lo scope host' 'local 0.0.0.0/0 dev lo scope host';do
 rm -f "$temporary/adds"
 install_routing
 install_routing
 test ! -f "$temporary/adds"
done
for fixture in '' 'local default dev eth0 scope host' 'local 10.0.0.0/8 dev lo scope host';do
 rm -f "$temporary/adds"
 install_routing
 test "$(cat "$temporary/adds")" = add
done
printf 'native route default/zero-prefix equivalence and negative fixtures passed\n'
