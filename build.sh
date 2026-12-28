#!/bin/bash
# Usage: build.sh board|debug|sim    (debug: board build with the Zephyr shell)
#        build.sh flash|flash-debug  (writes the last build to the board)
set -e
here=$(dirname "$(realpath "$0")")
export ZEPHYR_BASE=${ZEPHYR_BASE:-$HOME/zephyrproject/zephyr}
source "$ZEPHYR_BASE/../.venv/bin/activate"
board=frdm_mcxn947/mcxn947/cpu0
secret=$here/secret.conf
if [[ $1 == board || $1 == debug ]] && [ ! -e "$secret" ]; then
	(umask 077; echo "CONFIG_SINKR_PASSWORD=\"$(python3 -c 'import secrets
print("".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(16)))')\"" >"$secret")
	echo "New password for the stats page, user name sinkr: see $secret"
fi
case $1 in
board) west build -b $board "$here" -d "$here/build/board" -- -DEXTRA_CONF_FILE="$secret" ;;
debug) west build -b $board "$here" -d "$here/build/debug" -- "-DEXTRA_CONF_FILE=debug.conf;$secret" ;;
sim) west build -b native_sim/native/64 "$here" -d "$here/build/sim" ;;
flash) west flash -d "$here/build/board" -r pyocd --tool-opt="--script=$here/tools/pyocd_flash.py" --tool-opt="-Oload.pre_reset=off" ;;
flash-debug) west flash -d "$here/build/debug" -r pyocd --tool-opt="--script=$here/tools/pyocd_flash.py" --tool-opt="-Oload.pre_reset=off" ;;
*) sed -n '2,3s/^# //p' "$0"; exit 1 ;;
esac
