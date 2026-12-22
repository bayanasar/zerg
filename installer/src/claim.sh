# claim new|known: whether the data directory is this install's, whose id
# comes on the input. An empty one becomes so, unless the install is known to
# have data already: then its disk is not connected, or it was not moved.
# Without `claim` the rest of this script runs, at every start.
set -e
if [ "${1-}" = claim ]; then
	mark=/zerg-data/.zerg-install
	IFS= read -r id
	if [ -e "$mark" ]; then
		[ "$(cat "$mark")" = "$id" ] || exit 3
	# A disk of its own has a lost+found, new as it is.
	elif [ -n "$(ls -A /zerg-data | grep -vx lost+found)" ]; then
		exit 5
	elif [ "$2" = known ]; then
		exit 4
	else
		chmod 700 /zerg-data
		printf '%s\n' "$id" > "$mark"
	fi
	exit 0
fi
