#!/bin/sh
# Stands in for a reader: says in its title what it was started with.
printf '{"title":"%s|%s|%s","blocks":[],"cut":false}' "$(pwd)" "${HOME-none}" "$*"
