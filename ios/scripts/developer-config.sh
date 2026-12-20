#!/bin/bash
# developer-config.sh FILE: `make device`'s guard. A signed build needs
# DEVELOPMENT_TEAM, APP_BUNDLE_ID and APP_GROUP_ID in the untracked
# Config/Developer.xcconfig. Base.xcconfig includes it with `#include?`,
# which skips a missing file silently, and Base's placeholders would fill
# any key left out, so this fails loudly instead: on a missing file, a key
# missing or empty, or a value still the template's <...>.
set -euo pipefail
file=${1:?usage: developer-config.sh path/to/Developer.xcconfig}
keys=(DEVELOPMENT_TEAM APP_BUNDLE_ID APP_GROUP_ID)
fail() {
	echo "make device: $*" >&2
	echo "make device: copy Config/Developer.xcconfig.template to Config/Developer.xcconfig and set ${keys[*]} (docs/ios.md)" >&2
	exit 1
}
[[ -f $file ]] || fail "$file is missing"
bad=()
for k in "${keys[@]}"; do
	# The last assignment wins, as in xcconfig; comments and spaces dropped.
	v=$(sed -n "s|^[[:space:]]*${k}[[:space:]]*=[[:space:]]*\\([^/]*\\).*|\\1|p" "$file" | tail -n 1 | sed 's/[[:space:]]*$//')
	if [[ -z $v || $v == *'<'* ]]; then
		bad+=("$k")
	fi
done
((${#bad[@]} == 0)) || fail "$file has no value for ${bad[*]}"
echo "developer-config: ok: $file sets ${keys[*]}"
