# SPDX-License-Identifier: MIT OR Apache-2.0
# SPDX-FileCopyrightText: The sipnab contributors

# shellcheck shell=sh
# Sourced by scripts/test-pre-push.sh: the length rule of its nested-checkout
# fixture, in one place. Tested by scripts/tests/test_lib_long_path.py.

# long_dir <base> <path_max>
# Print a directory path under <base> that is <path_max> - 14 bytes long: a
# file `x.rs` in it has a path 9 bytes under <path_max>, and the same path
# under the non-Linux gate's shim tree (target/nonlinux-shim/tree/, 26 bytes)
# is longer than <path_max>. The path is <base>, then components of 200 zeros,
# then one last component of 1 to 201 zeros; no component passes NAME_MAX
# (255). Nothing is created.
#
# <path_max> is the host's, from `getconf PATH_MAX <dir>`: 4096 on Linux, 1024
# on macOS. The fixture once used 4096 on every host, and on macOS `mkdir -p`
# of its 4082-byte path failed under `set -eu` and stopped the script
# (TEST-PRE-PUSH-SH-STOPS-ON-DARWIN, job 127024463090).
#
# Exit status 1, with a line on stderr and nothing on stdout, when <base> is not
# an absolute path, <path_max> is not a positive whole number, or <base> leaves
# no room for a last component.
long_dir() {
	_ld_base=${1:-}
	_ld_max=${2:-}
	case $_ld_base in
	/*) ;;
	*)
		printf 'long_dir: base %s is not an absolute path\n' "'$_ld_base'" >&2
		return 1
		;;
	esac
	case $_ld_max in
	'' | *[!0-9]* | 0*)
		printf 'long_dir: PATH_MAX %s is not a positive whole number\n' "'$_ld_max'" >&2
		return 1
		;;
	esac
	_ld_target=$((_ld_max - 14))
	_ld_path=$_ld_base
	# Room for a last component of at least one byte, and its slash.
	if [ $((${#_ld_path} + 2)) -gt "$_ld_target" ]; then
		printf 'long_dir: base of %s bytes leaves no room under PATH_MAX %s\n' "${#_ld_path}" "$_ld_max" >&2
		return 1
	fi
	_ld_seg=$(printf '%0200d' 0)
	# A segment is added only while a last component of one byte still fits
	# after it: slash and 200 bytes, then slash and one byte.
	while [ $((${#_ld_path} + 201 + 2)) -le "$_ld_target" ]; do
		_ld_path="$_ld_path/$_ld_seg"
	done
	_ld_last=$((_ld_target - ${#_ld_path} - 1))
	printf '%s/%s\n' "$_ld_path" "$(printf "%0${_ld_last}d" 0)"
}
