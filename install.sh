#!/bin/sh
# Writes a BBOT preset that points at this folder's module,
# so that the preset works from any folder.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
dest="${BBOT_HOME:-$HOME/.bbot}/presets"
mkdir -p "$dest"
sed "s|^  - disclose_modules\$|  - $here/disclose_modules|" "$here/disclose-lookup.yml" > "$dest/disclose-lookup.yml"
if ! grep -q "^  - $here/disclose_modules\$" "$dest/disclose-lookup.yml"; then
  echo "Could not write the module path into $dest/disclose-lookup.yml" >&2
  exit 1
fi
echo "Wrote $dest/disclose-lookup.yml"
echo "Try it: bbot -p $dest/disclose-lookup.yml -t example.com"
