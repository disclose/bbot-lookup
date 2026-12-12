#!/bin/sh
# Writes a BBOT preset that points at this folder's module,
# so that the preset works from any folder.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
dest="$HOME/.bbot/presets"
out="$dest/disclose-lookup.yml"
case "$here" in
  *\"*|*\\*|*\|*|*\&*)
    echo "This folder's path has a character the preset cannot hold safely: $here" >&2
    echo "Move the folder, or copy disclose-lookup.yml and set module_dirs by hand." >&2
    exit 1 ;;
esac
mkdir -p "$dest"
if [ -e "$out" ]; then
  cp "$out" "$out.bak"
  echo "Kept the previous preset as $out.bak"
fi
# the path is written as a quoted YAML string, so spaces and # are safe
sed "s|^  - disclose_modules\$|  - \"$here/disclose_modules\"|" "$here/disclose-lookup.yml" > "$out"
if ! grep -qF "  - \"$here/disclose_modules\"" "$out"; then
  echo "Could not write the module path into $out" >&2
  exit 1
fi
echo "Wrote $out"
echo "Try it: bbot -p \"$out\" -t example.com"
