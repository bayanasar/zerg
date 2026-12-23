#!/bin/sh
# The files of a home, for pub. zerg put this here, with what it needs beside
# it in this folder, and writes all of it anew when it is run again.
#
#   sh run          runs it until it is stopped
#   sh run start    leaves it running, for a system that starts this at boot
#   sh run stop     stops what `start` left running
set -eu
umask 022
dir=$(cd -P "$(dirname "$0")" && pwd -P)
program=$dir/bin/kuri-pub-files

# The process that `start` left, if it is there: a number may be another's
# by now.
kept() {
	[ -s "$dir/pid" ] || return 1
	pid=$(cat "$dir/pid")
	{ tr '\0' ' ' < "/proc/$pid/cmdline"; } 2> /dev/null | grep -qF "$dir/run keep "
}

case ${1:-run} in
run)
	folder=$(cat "$dir/.folder")
	# Its disk may come after this. Whoever started this starts it again, and
	# that is needed: a service may see only what was mounted before it.
	[ -d "$folder" ] || echo "waiting for $folder"
	n=0
	until [ -d "$folder" ]; do
		n=$((n + 1))
		[ "$n" -lt 12 ] || exit 0
		sleep 5
	done
	"$program" prepare "$dir/files.toml"
	# The page of this release. The channel is pointed to it only if it
	# points to none yet: after that, an owner moves it.
	"$program" publish "$dir/files.toml" app kuri-pub "$(cat "$dir/pages/version")" \
		"$dir/pages/source" "$dir/pages/app" stable
	own=$dir/state/own
	[ -s "$own/gateway" ] || [ -s "$own/gateway.ticket" ] || echo "waiting for a ticket"
	until [ -s "$own/gateway" ] || [ -s "$own/gateway.ticket" ]; do sleep 2; done
	exec "$program" "$dir/files.toml"
	;;
start)
	! kept || exit 0
	rm -f "$dir/pid"
	nohup sh "$dir/run" keep now > /dev/null 2>&1 < /dev/null &
	for _ in 1 2 3 4 5 6 7 8 9; do
		! kept || exit 0
		sleep 1
	done
	echo "it did not start" >&2
	exit 1
	;;
keep) # What `start` leaves: starts it again whenever it ends.
	echo $$ > "$dir/pid"
	child=
	trap 'trap - TERM; [ -z "$child" ] || kill "$child"; wait; rm -f "$dir/pid"; exit 0' TERM INT
	while :; do
		# Two of these at most, however long it runs, and for no one else.
		if [ -f "$dir/log" ] && [ "$(wc -c < "$dir/log")" -gt 1000000 ]; then
			mv "$dir/log" "$dir/log.old"
		fi
		(umask 077 && : >> "$dir/log")
		sh "$dir/run" run >> "$dir/log" 2>&1 &
		child=$!
		wait "$child" || :
		sleep 10 &
		child=$!
		wait "$child" || :
	done
	;;
stop)
	kept || exit 0
	kill "$pid"
	n=0
	while kept; do
		n=$((n + 1))
		[ "$n" -lt 30 ] || kill -9 "$pid"
		sleep 1
	done
	;;
is_up) kept ;;
*)
	echo "usage: sh $dir/run [start | stop]" >&2
	exit 2
	;;
esac
