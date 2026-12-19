#!/bin/sh
# The strictly admitted native bare repository was initialized without any
# templates. Git does not create its top-level info/ directory in that case.
# Create only the worker's local exclusion metadata, after startup preflight.
set -eu
: "${GIT_DIR:?Missing Git directory}"
info="$GIT_DIR/info"
exclude="$info/exclude"
[ -d "$GIT_DIR" ] && [ ! -L "$GIT_DIR" ] || exit 1
if [ -L "$info" ] || { [ -e "$info" ] && [ ! -d "$info" ]; }; then exit 1; fi
if [ ! -d "$info" ]; then
  mkdir -m 755 "$info"
fi
if [ -L "$exclude" ] || { [ -e "$exclude" ] && [ ! -f "$exclude" ]; }; then exit 1; fi
# Never truncate a previously linked inode. The temporary file is local
# metadata on the same existing Git LV and is atomically renamed.
temp="$(mktemp "$info/.gtmd-exclude.XXXXXX")"
trap 'rm -f -- "$temp"' EXIT
trap 'exit 1' HUP INT TERM
printf '%s\n' '.stfolder' '.stversions/' '.stignore' '.syncthing.*' > "$temp"
mv -f -- "$temp" "$exclude"
trap - EXIT HUP INT TERM
