#!/bin/bash
# Runs only after the mount, capability and syscall restrictions are active.
# Sourcing at global scope matters: saved environments contain Bash declare
# statements whose meaning changes inside a function.
shopt -s extglob
umask 022
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
/usr/bin/bzip2 -dc /run/rediman/input.bz2 > /run/rediman/env.sh || exit 1
source /run/rediman/env.sh || exit 1

export EBUILD_PHASE=$1 EBUILD_PHASE_FUNC=pkg_$1 CATEGORY=$2 PN=$3 PF=$4 PVR=$5 SLOT=$6
export PORTAGE_REPO_NAME=$7 PORTAGE_BUILDDIR=$8 REPLACING_VERSIONS=$9 REPLACED_BY_VERSION=${10}
export USE=${11} IUSE_EFFECTIVE=${12} FEATURES=${13} PORTAGE_FEATURES=${13}
export CONFIG_PROTECT=${14} CONFIG_PROTECT_MASK=${15}
export PV=${PVR%-r+([0-9])} PR=r0
[[ $PVR != "$PV" ]] && PR=${PVR##*-}
export P=$PN-$PV MERGE_TYPE=binary EMERGE_FROM=binary
# Portage strips trailing slashes in EAPI 7 and later, including the sole
# slash of the real root. Older ebuilds concatenate directory names directly.
export ROOT=/ EROOT=/ EPREFIX= SYSROOT= ESYSROOT= BROOT=
[[ ${EAPI:-0} == [0-6] ]] || { ROOT=; EROOT=; }
unset D ED
if [[ $EBUILD_PHASE == preinst ]]; then
    export D=$PORTAGE_BUILDDIR/image ED=$PORTAGE_BUILDDIR/image
    [[ ${EAPI:-0} != [0-6] ]] || { D+=/; ED+=/; }
fi
export T=$PORTAGE_BUILDDIR/temp WORKDIR=$PORTAGE_BUILDDIR/work HOME=/root
export PORTAGE_TMPDIR=/var/tmp TMPDIR=/tmp PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PORTAGE_GRPNAME=portage PORTAGE_USERNAME=portage EBUILD_MASTER_PID=$BASHPID
# Portage resets these merge-locale categories when it loads a binary
# environment. Keep LC_ALL=C through sourcing to suppress builder-locale
# diagnostics, then expose the stage3's invariant C UTF-8 merge locale.
export LANG=C.UTF-8 LC_CTYPE=C.UTF-8 LC_COLLATE=C LC_MESSAGES=C LC_MONETARY=C LC_NUMERIC=C LC_PAPER=C LC_TIME=C
unset LC_ALL x
export NOCOLOR=true TERM=dumb
unset PORTAGE_EBUILD_EXTRA_SOURCE PORTAGE_IPC_DAEMON PORTAGE_UPDATE_ENV PORTAGE_LOG_FILE
unset BASH_ENV ENV LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH
mkdir -p "$T/logging" "$WORKDIR" || exit 1

# Reuse the target Portage's EAPI-dependent Bash libraries. Its Python and
# IPC package-query backend are replaced with the frozen native VDB oracle.
export PORTAGE_BIN_PATH=/run/rediman/portage
source "$PORTAGE_BIN_PATH/isolated-functions.sh" || exit 1
source "$PORTAGE_BIN_PATH/phase-helpers.sh" || exit 1
source "$PORTAGE_BIN_PATH/save-ebuild-env.sh" || exit 1

__unset_colors

___rediman_query() {
    local rc
    /run/rediman/rediman hook-query "$@" && return 0
    rc=$?
    (( rc == 1 )) && return 1
    die "invalid package query: $*"
}
has_version() { ___rediman_query has_version "$@"; }
best_version() { ___rediman_query best_version "$@"; }

# An unsupported helper can be called deep inside a conditional or
# subprocess. Propagate a missing command even if the calling shell ignores
# its exit status.
command_not_found_handle() {
    printf >&2 '%s: unsupported hook command %s\n' "$EBUILD_PHASE_FUNC" "$1"
    : >/run/rediman/failed
    return 127
}
declare -F "$EBUILD_PHASE_FUNC" >/dev/null || die "missing $EBUILD_PHASE_FUNC"
cd "$PORTAGE_BUILDDIR" || exit 1
# As in ebuild.sh, bare false (e.g. the final USE conditional in pkg_setup)
# does not fail the phase; die signals the master shell from subshells.
___raw_status=0
for ___func in "pre_$EBUILD_PHASE_FUNC" "$EBUILD_PHASE_FUNC" "post_$EBUILD_PHASE_FUNC"; do
    if declare -F "$___func" >/dev/null; then
        "$___func"
        ___code=$?
        [[ $___func != "$EBUILD_PHASE_FUNC" ]] || ___raw_status=$___code
    fi
done
[[ ! -e /run/rediman/failed ]] || exit 1

# Use Portage's own build-environment pruning. Supply its final printer with
# the manager/readonly-variable filter in Bash, so arrays, quoted newlines
# and eclass functions round-trip without a text parser or Portage Python.
set -o pipefail
(
    unset -f command_not_found_handle
    declare() {
        if [[ $# == 1 && $1 == -p ]]; then
            for ___key in $(compgen -v); do
                case "$___key" in
                    ___*|BASH*|EUID|UID|PPID|GROUPS|DIRSTACK|FUNCNAME|PIPESTATUS|SHELLOPTS|BASHPID|RANDOM|SRANDOM|SECONDS|EPOCH*|LINENO|OPTARG|OPTIND|OPTERR|IFS|SHLVL|PWD|OLDPWD|HOSTNAME|HOSTTYPE|MACHTYPE|OSTYPE|HISTCMD|COMP_WORDBREAKS|PS[0-4]|_|PATH|HOME|TMPDIR) continue ;;
                    D|ED|ROOT|EROOT|SYSROOT|ESYSROOT|BROOT|EPREFIX|T|WORKDIR|MERGE_TYPE|EMERGE_FROM|EBUILD_PHASE*|EBUILD_MASTER_PID|REPLACING_VERSIONS|REPLACED_BY_VERSION|PORTAGE_BIN_PATH|PORTAGE_BUILDDIR|PORTAGE_TMPDIR|PORTAGE_GRPNAME|PORTAGE_USERNAME|PORTAGE_REPO_NAME|CONFIG_PROTECT|CONFIG_PROTECT_MASK|SANDBOX_*|NOCOLOR|TERM|__EBEGIN_EEND_COUNT) continue ;;
                esac
                [[ ${!___key@a} == *r* ]] && continue
                builtin declare -p "$___key" || return 1
            done
        elif [[ $# == 1 && $1 == -fp ]]; then
            unset -f declare
            builtin declare -fp
        else
            builtin declare "$@"
        fi
    }
    __save_ebuild_env --exclude-init-phases
) | /usr/bin/bzip2 -9c > /run/rediman/next.bz2 || exit 1
printf '%s\n' "$___raw_status" > /run/rediman/completed || exit 1
