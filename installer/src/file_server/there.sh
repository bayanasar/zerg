# What zerg does on a home's file server, as `sh -c THIS zerg COMMAND ...`,
# for root there or for an account that is none. It asks for no more than
# what every NAS has: sh, awk, ls and tar. What it finds out is a word and
# its value on each line of standard output; why it stops is on standard
# error, and it exits with 6.
set -eu
umask 022
PATH=$PATH:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

no() {
	echo "$*" >&2
	exit 6
}

# only_ours DIR: stops unless DIR and all it is in are root's or this
# account's, and nobody else can put anything in their place. What is in DIR
# is run. A folder above it may be everyone's if, like /tmp, it lets no one
# touch what is another's. Whoever has / is as good as root: in a container
# that is another number.
only_ours() {
	me=$(id -u)
	root=$(ls -ldn / | awk '{ print $3 }')
	at=$(cd -P "$1" && pwd -P)
	above=no
	while :; do
		ls -ldn "$at" | awk -v me="$me" -v root="$root" -v above="$above" '
			$3 != 0 && $3 != root && $3 != me { exit 1 }
			$1 ~ /^d....-..-.[.]?$/ { exit 0 }
			above == "yes" && $1 ~ /^d........[tT][.]?$/ { exit 0 }
			{ exit 1 }
		' || case $(ls -ld "$at") in
			??????????+*) no "$at has an access list, so it cannot be told who may write in it, and what is in it cannot be run" ;;
			*) no "others may write in $at, so what is in it cannot be run" ;;
			esac
		[ "$at" != / ] || return 0
		at=${at%/*}
		at=${at:-/}
		above=yes
	done
}

# ours DIR: stops unless DIR is one that zerg made.
ours() {
	[ -d "$1" ] && [ ! -L "$1" ] && [ -f "$1/.zerg" ] ||
		no "$1 is there, and is not zerg's: move it away, or remove it"
	only_ours "$1"
}

command=$1
shift
case $command in
about) # What this machine is, and who this account is on it.
	echo "system $(uname -s)"
	echo "machine $(uname -m)"
	echo "uid $(id -u)"
	echo "home $(cd -P ~ 2> /dev/null && pwd -P)"
	# From where it was signed in to. With sudo this is not known any more.
	[ -z "${SSH_CONNECTION:-}" ] || echo "sees ${SSH_CONNECTION%% *}"
	! command -v sudo > /dev/null || echo "sudo yes"
	command -v tar > /dev/null || no "it has no tar, which the program is unpacked with"
	# A NAS's own system puts its /etc back when it starts or is updated,
	# whatever starts its services: each documents a way of its own.
	if [ -e /etc/synoinfo.conf ]; then
		echo "boot synology"
	elif [ -e /etc/config/uLinux.conf ]; then
		echo "boot qnap"
	elif command -v midclt > /dev/null; then
		echo "boot truenas"
	elif [ -d /run/systemd/system ]; then
		echo "boot systemd"
	fi
	;;

me) # The name of this account.
	echo "name $(id -un)"
	;;

folder) # PATH: what is known of a folder that may not be there yet.
	near=$1
	if [ -d "$near" ]; then
		echo "there yes"
	elif [ -e "$near" ] || [ -L "$near" ]; then
		no "$near is there, and is no folder"
	fi
	while [ ! -d "$near" ]; do
		near=${near%/*}
		near=${near:-/}
	done
	echo "near $near"
	near=$(cd -P "$near" && pwd -P)
	echo "real $near"
	uid=$(ls -ldn "$near" | awk '{ print $3 }')
	echo "owner $(awk -F: -v uid="$uid" '$3 == uid { print $1; exit }' /etc/passwd)"
	# The last of those that hold it, since one can be over another.
	awk -v path="$near/" '
		{ at = $2 == "/" ? "/" : $2 "/" }
		index(path, at) == 1 && length(at) >= length(best) { best = at; on = $2; type = $3 }
		END { print "mount " on; print "type " type }
	' /proc/mounts
	df -Pk "$near" | awk 'END { print "free " $(NF - 2) }'
	;;

root_alone) # DIR: whether only root may write there.
	(only_ours "$1") 2> /dev/null || no "$1 is not root's alone"
	;;

user) # NAME: whether it is an account here, and not root's.
	uid=$(id -u -- "$1" 2> /dev/null) || no "it has no user $1"
	[ "$uid" != 0 ] || no "$1 is root"
	;;

stand) # DIR PROGRAM: which version is there, and whether it runs.
	[ -e "$1" ] || [ -L "$1" ] || exit 0
	ours "$1"
	[ ! -f "$1/held" ] || echo "held $(cat "$1/held")"
	;;

make) # DIR: the folder of the program.
	if [ -e "$1" ] || [ -L "$1" ]; then
		ours "$1"
	else
		mkdir "$1" || no "$1 could not be made"
		only_ours "$1"
		: > "$1/.zerg"
	fi
	;;

put) # DIR HELD: the program and the pages, a tar on standard input.
	ours "$1"
	cd "$1"
	# What runs is not what is here, until it is started again.
	: > due
	rm -rf new held
	mkdir new
	# As whoever runs this, whoever packed it.
	tar -xof - -C new || no "what was sent could not be unpacked in $1"
	chown -R "$(id -u):$(id -g)" new
	chmod -R u+rwX,go+rX,go-w new
	said=$(new/bin/kuri-pub-files 2>&1) || :
	case $said in
	*usage*) ;;
	*) no "the program does not run there: $said" ;;
	esac
	for part in bin pages; do
		rm -rf "$part"
		mv "new/$part" "$part"
	done
	rm -rf new
	sync
	# Written last: a run that is stopped before this is done again.
	printf '%s\n' "$2" > held
	;;

write) # DIR NAME: a small file, its text on standard input.
	ours "$1"
	cd "$1"
	cat > ".$2.part"
	if [ -f "$2" ] && cmp -s ".$2.part" "$2"; then
		rm -f ".$2.part"
	else
		: > due
		sync
		mv ".$2.part" "$2"
	fi
	;;

folder_make) # DIR PATH USER: the household's folder, whose it is said to be.
	ours "$1"
	owner=$(id -u -- "$3"):$(id -g -- "$3")
	known=$1/.folder
	folder "$2" "$2" "$owner"
	# What is in it is that user's to make, so that root makes nothing where
	# the user could have the way lead elsewhere, as in their own home. What
	# cannot be made like this, `prepare` makes or says why.
	if [ "$(id -u)" = 0 ] && [ "${owner%%:*}" != 0 ]; then
		# The store is for no one else, as the program makes it too.
		for made in 700:store 755:delivered; do
			at=$2/${made#*:}
			[ -e "$at" ] ||
				su -s /bin/sh "$3" -c 'mkdir -m "$1" "$2"' sh "${made%%:*}" "$at" >&2 || :
		done
	fi
	;;

prepare) # DIR
	ours "$1"
	"$1/bin/kuri-pub-files" prepare "$1/files.toml" >&2 || no "the program cannot work in its folders"
	;;

mark) # DIR FOLDER: leaves a mark, and says its name and its text.
	ours "$1"
	left=$("$1/bin/kuri-pub-files" mark "$2")
	echo "name ${left%% *}"
	echo "text ${left#* }"
	;;

unmark) # DIR FOLDER NAME
	ours "$1"
	"$1/bin/kuri-pub-files" unmark "$2" "$3"
	;;

paired) # DIR: which of the programs the gateway has let in: `in`, or
	# `waits` while there still is a ticket.
	ours "$1"
	for name in own depot drive; do
		if [ -e "$1/state/$name/gateway.ticket" ]; then
			echo "$name waits"
		elif [ -s "$1/state/$name/gateway" ]; then
			echo "$name in"
		fi
	done
	;;

forget) # DIR: that any gateway has let them in.
	ours "$1"
	for name in own depot drive; do
		rm -f "$1/state/$name/gateway" "$1/state/$name/gateway.ticket"
	done
	;;

ticket) # DIR NAME: a ticket for one of them, on standard input.
	ours "$1"
	at=$1/state/$2
	umask 077
	if [ "$2" = own ]; then
		mkdir -p "$at"
	fi
	[ -d "$at" ] && [ ! -L "$at" ] || no "$at is not there"
	# Beside the program, where only it and root write: the folder it goes to
	# is another user's, who could have a link there.
	cat > "$1/.ticket"
	[ -s "$1/.ticket" ] || no "no ticket came"
	chown -h "$(ls -ldn "$at" | awk '{ print $3 ":" $4 }')" "$1/.ticket"
	[ ! -d "$at/gateway.ticket" ] || no "$at/gateway.ticket is a folder"
	# With -T it is never put in a folder that is there by now. Not every
	# system's knows it.
	: > "$1/.try"
	if mv -fT "$1/.try" "$1/.tried" 2> /dev/null; then
		rm -f "$1/.tried"
		mv -fT "$1/.ticket" "$at/gateway.ticket"
	else
		rm -f "$1/.try"
		mv -f "$1/.ticket" "$at/gateway.ticket"
	fi
	;;

said) # DIR SYSTEMD: the last the program said.
	ours "$1"
	if [ "$2" = yes ]; then
		journalctl -u zerg-files.service -n 12 -o cat --no-pager
	else
		tail -n 12 "$1/log"
	fi
	;;

unit) # DIR: its start by systemd, whose unit is beside the program.
	ours "$1"
	unit=/etc/systemd/system/zerg-files.service
	if [ -e "$unit" ] && ! grep -q '^# zerg' "$unit"; then
		no "$unit is there, and is not zerg's"
	fi
	cp "$1/zerg-files.service" "$unit.part"
	mv "$unit.part" "$unit"
	systemctl daemon-reload
	systemctl enable zerg-files.service >&2
	systemctl restart zerg-files.service
	rm -f "$1/due"
	;;

start | stop) # DIR SYSTEMD
	ours "$1"
	if [ "$2" = yes ]; then
		[ ! -e /etc/systemd/system/zerg-files.service ] ||
			systemctl "$command" zerg-files.service
	elif [ -f "$1/run" ]; then
		sh "$1/run" "$command"
	fi
	[ "$command" = stop ] || rm -f "$1/due"
	;;

up) # DIR SYSTEMD: whether it runs, and as what is here now.
	ours "$1"
	if [ "$2" = yes ]; then
		! systemctl is-active zerg-files.service > /dev/null 2>&1 || echo "up yes"
	elif [ -f "$1/run" ] && sh "$1/run" is_up; then
		echo "up yes"
	fi
	[ ! -e "$1/due" ] || echo "due yes"
	;;

*) no "there is nothing called $command" ;;
esac
