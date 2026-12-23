# folder PATH HERE OWNER: the folder of the household's own files, PATH on the
# machine and HERE in this container. One that is there is left as it is. One
# that is not is made, once: if it was there before, its disk is not
# connected, and what is written now would be under it when it is again.
folder() {
	known=${known:-/zerg-data/.folder}
	if [ ! -d "$2" ]; then
		if [ -e "$known" ] && [ "$(cat "$known")" = "$1" ]; then
			echo "$1 is not there, and it was before: connect the disk it is on, or make the folder yourself to begin with an empty one" >&2
			exit 6
		fi
		mkdir "$2"
		chown -h "$3" "$2"
	fi
	[ -e "$known" ] && [ "$(cat "$known")" = "$1" ] || printf '%s\n' "$1" > "$known"
}
