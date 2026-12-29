#!/bin/bash
# Runs test groups against the Linux build, each in its own network namespace.
# No root needed, and nothing reaches the real network.
# Usage: sim.sh path/to/zephyr.exe [group...]
exe=$(realpath "$1"); shift
here=$(dirname "$(realpath "$0")")
groups=${*:-protocols telnet lines ssh talk limits load vanish silent garbage ipv6 lights persist}

run() {
	seed=-seed-random
	# After a restart: the same MAC, so the same DHCP address, like the board.
	case $1 in persist | restored | damaged) seed=-seed=4033 ;; esac
	"$exe" "$seed" -eth-if=trap0 -flash="$2.flash" >"$2.console" 2>&1 &
	program=$!
	python3 -I "$here/check.py" 10.99.0.2 "$1" --sources 10.99 --dev trap0 --console "$2.console"
}

one() {
	ip link set lo up
	ip tuntap add dev trap0 mode tap
	ip link set trap0 up
	ip addr add 10.99.0.1/16 dev trap0
	ip -6 addr add fd99::1/64 dev trap0 nodad
	dnsmasq --conf-file=/dev/null --no-daemon --user=root --port=0 --interface=trap0 \
		--bind-interfaces --leasefile-ro --enable-ra --dhcp-range=fd99::,ra-only \
		--dhcp-range=10.99.0.2,10.99.0.2,255.255.0.0,1h >"$2.dhcp" 2>&1 &
	run "$1" "$2"
	result=$?
	if [ "$1" = persist ]; then # restart, then restart with damaged flash
		kill $program; sleep 2
		run restored "$2" || result=1
		kill $program; sleep 2
		head -c "$(stat -c %s "$2.flash")" /dev/urandom >"$2.flash"
		run damaged "$2" || result=1
	fi
	if [ "$1" = limits ]; then
		if grep -q "DHCPACK.* sinkr$" "$2.dhcp"; then
			echo "limits: ok   DHCP server sees the name sinkr"
		else
			echo "limits: FAIL no host name in DHCP"
			result=1
		fi
	fi
	kill -0 $program 2>/dev/null || { echo "$1: FAIL the program died"; result=1; }
	kill %1 $program 2>/dev/null
	return $result
}

if [ "$1" = --inside ]; then
	one "$2" "$3"
	exit
fi
out=$(mktemp -d)
for g in $groups; do
	unshare -Urn "$0" "$exe" --inside "$g" "$out/$g" >"$out/$g.result" 2>&1 &
	pids+=($!)
done
status=0
for p in "${pids[@]}"; do wait "$p" || status=1; done
cat "$out"/*.result
echo "consoles in $out"
exit $status
