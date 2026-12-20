# shellcheck shell=bash
# lab/lib/hash.sh: lab_hash, for the host-side scripts (lab/run.sh and
# lab/lib/linux-profile.sh; bash 3.2 or later).

# lab_hash [file]...: one "<sha256 hex>  <name>" line per file, or one for
# stdin ("-") when no file is named, from sha256sum where it exists, else
# shasum -a 256 (the two print the same lines). Its status is the tool's;
# callers also refuse an empty result, which is what a missing or broken
# tool leaves behind.
lab_hash() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$@"
	else
		shasum -a 256 "$@"
	fi
}
