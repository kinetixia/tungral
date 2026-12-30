#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
# Change the set of Tungral AppArmor profiles as one step, and undo the last such change.
# install.sh runs "apply". "restore" is run by hand. DESTDIR names the file tree.
# "keep", "putback" and "differs" save the loaded policy of profiles, load it again and compare.
set -euo pipefail
shopt -s nullglob
export LC_ALL=C
# shellcheck source-path=SCRIPTDIR source=record.sh
. "$(dirname "$0")/record.sh"
usage() {
    echo 'Usage: profile-set.sh restore' >&2
    echo '       profile-set.sh apply [--load] [--disable-xorg | --enable-xorg] SOURCE [+NAME | -NAME]...' >&2
    echo '       profile-set.sh keep | putback | differs DIR LABEL...' >&2
    exit 2
}
dest=${DESTDIR:-}
if [[ -n $dest && $(realpath -m "$dest") == / ]]; then dest=; fi
[[ -z $dest || $dest = /* ]] || { echo 'DESTDIR must be absolute' >&2; exit 2; }
dest=${dest%/}
base=/etc/apparmor.d
record=/etc/tungral/xorg-profile-disabled
record_text='Disabled by install.sh in favor of tungral.Xorg'
store=$dest/usr/local/share/tungral/profiles-previous
manifest=$dest/usr/local/share/tungral/install.manifest
kernel=$dest/sys/kernel/security/apparmor/profiles
policy=$dest/sys/kernel/security/apparmor/policy/profiles
boot=/proc/sys/kernel/random/boot_id
load=no

label() { if [[ $1 == tungral* ]]; then echo "$1"; else echo "tungral-$1"; fi; }
loaded() { [[ $load == yes ]] && grep -qs "^$1 (" "$kernel"; }
digest() { local sum; sum=$(sha256sum); echo "f:${sum%% *}"; }
# The content of a path below the tree: absent, a link target or a file digest.
state() {
    if [[ -L $dest$1 ]]; then echo "l:$(readlink "$dest$1")"
    elif [[ -e $dest$1 ]]; then digest <"$dest$1"
    else echo -; fi
}

# Directory in apparmorfs of a loaded profile. A child profile is named parent//child.
slot() {
    local base=$policy rest=$1 part dir name found
    while :; do
        part=${rest%%//*} found=
        for dir in "$base"/*/; do
            name=
            { read -r name <"$dir/name"; } 2>/dev/null || true
            if [[ $name == "$part" ]]; then found=${dir%/}; break; fi
        done
        [[ -n $found ]] || return 1
        [[ $rest == *//* ]] || { echo "$found"; return 0; }
        base=$found/profiles rest=${rest#*//}
    done
}
# A loaded profile and its child profiles, parents first.
family() {
    local dir name
    dir=$(slot "$1") || return 0
    echo "$1"
    for dir in "$dir"/profiles/*/; do
        name=
        { read -r name <"$dir/name"; } 2>/dev/null || continue
        family "$1//$name"
    done
}
# Hashes and mode of a loaded profile, with "-" for what the kernel does not show.
fingerprint() {
    local dir file value line=
    dir=$(slot "$1") || { echo absent; return 0; }
    for file in sha256 raw_sha256 mode; do
        value=-
        { read -r value <"$dir/$file"; } 2>/dev/null || true
        line+="$value "
    done
    echo "${line% }"
}

# Save the loaded policy of the given profiles into $1, root only. The kernel keeps the binary
# policy as it was loaded, which can differ from the profile file. A child profile has a binary of
# its own, and one load can hold several profiles, so all of those are saved too.
keep() {
    local dir=$1 label from name other shared=' '; shift
    local -a all=()
    (umask 077; mkdir -p "$dir")
    cat "$boot" >"$dir/boot"
    for label in "$@"; do
        while read -r name; do all+=("$name"); done < <(family "$label")
    done
    for name in "${all[@]}"; do
        other=$(readlink "$(slot "$name")/raw_data" 2>/dev/null) || continue
        shared+="${other##*raw_data/} "
    done
    for from in "$policy"/*/; do
        name=
        { read -r name <"$from/name"; } 2>/dev/null || continue
        other=$(readlink "${from}raw_data" 2>/dev/null) || continue
        [[ $shared == *" ${other##*raw_data/} "* && " ${all[*]} " != *" $name "* ]] || continue
        while read -r name; do all+=("$name"); done < <(family "$name")
    done
    for name in "${all[@]}"; do
        from=$(slot "$name") || continue
        label=${name//\//%}
        echo "$name" >>"$dir/order"
        fingerprint "$name" >"$dir/$label.was"
        if ! (umask 077; cat "$from/raw_data" >"$dir/$label.policy") 2>/dev/null || [[ ! -s $dir/$label.policy ]]; then
            rm -f -- "$dir/$label.policy"
            echo "The kernel does not export the loaded policy of $name (apparmor.export_binary=0 or no permission). A rollback loads its file." >&2
        fi
    done
}

# Whether the saved policy of a label can be loaded in this boot.
kept() {
    [[ -f $1/${2//\//%}.policy && -f $1/boot && $(<"$1/boot") == "$(<"$boot")" ]]
}

# The saved names of a profile and its child profiles, parents first.
saved_family() {
    local name
    [[ -f $1/order ]] || return 0
    while read -r name; do
        if [[ $name == "$2" || $name == "$2//"* ]]; then echo "$name"; fi
    done <"$1/order"
}

# Of the given profiles and their children, those that are not loaded as they were saved.
differs() {
    local dir=$1 label name; shift
    for label in "$@"; do
        [[ -f $dir/${label//\//%}.was ]] || continue
        while read -r name; do
            [[ $(fingerprint "$name") == "$(<"$dir/${name//\//%}.was")" ]] || echo "$name"
        done < <(saved_family "$dir" "$label")
        while read -r name; do
            [[ -f $dir/${name//\//%}.was ]] || echo "$name"
        done < <(family "$label")
    done
}

# Load the saved policy of the given profiles and their children and compare hashes and mode.
putback() {
    local dir=$1 label name failed=0; shift
    for label in "$@"; do
        if ! kept "$dir" "$label"; then
            echo "No loaded policy of $label is saved for this boot." >&2
            failed=1
            continue
        fi
        # A replaced parent keeps the children that are loaded, so each one is replaced too.
        while read -r name; do
            apparmor_parser -B -r "$dir/${name//\//%}.policy" || { echo "Failed to load $name" >&2; failed=1; }
        done < <(saved_family "$dir" "$label")
        while read -r name; do
            [[ -f $dir/${name//\//%}.was ]] ||
                printf '%s' "$name" >"$dest/sys/kernel/security/apparmor/.remove" || failed=1
        done < <(family "$label")
        if [[ -n $(differs "$dir" "$label") ]]; then
            echo "The loaded policy of $label does not match the saved hashes and mode." >&2
            failed=1
        fi
    done
    return "$failed"
}

# Put back what a record holds. A path that differs from both sides of the record was changed by
# someone else and stays. $1 is the record, $2 is "abort" for a run that did not finish.
undo() {
    local dir=$1 why=$2 kind a b c d path file failed=0
    local -A before=() after=() verdict=()
    local -a paths=() names=() files=() was=() now=() entries=() exact=()
    while read -r kind a b c d; do
        case $kind in
            path) paths+=("$a"); before[$a]=$b; after[$a]=$c ;;
            label) names+=("$a"); files+=("$b"); was+=("$c"); now+=("$d") ;;
            manifest) entries+=("$a $b $c") ;;
            *) echo "Unexpected line in $dir/changes: $kind" >&2; return 1 ;;
        esac
    done <"$dir/changes"
    for path in "${paths[@]}"; do
        a=$(state "$path")
        if [[ $a == "${before[$path]}" ]]; then verdict[$path]=same
        elif [[ $a == "${after[$path]}" ]]; then verdict[$path]=revert
        else verdict[$path]=keep; echo "Kept $path, which was changed after the installer run."; fi
    done
    # Two profiles for one program leave it unconfined.
    if [[ ${verdict[$base/tungral.Xorg]:-} == keep && -e $dest$base/tungral.Xorg ]]; then
        for path in "$base/disable/Xorg" "$record"; do
            [[ -z ${verdict[$path]:-} ]] || verdict[$path]=keep
        done
        echo "Debian's Xorg profile stays as it is, because the changed tungral.Xorg is kept."
    fi
    for i in "${!names[@]}"; do
        [[ ${was[i]} == no && ${verdict[${files[i]}]:-} != keep ]] || continue
        loaded "${names[i]}" || continue
        file=$dest${files[i]}
        [[ -f $file ]] || file=$dir/saved/${files[i]##*/}
        apparmor_parser -R "$file" || { echo "Failed to unload ${names[i]}" >&2; failed=1; }
    done
    for path in "${paths[@]}"; do
        [[ ${verdict[$path]} == revert ]] || continue
        case ${before[$path]} in
            -) rm -f -- "$dest$path" || failed=1 ;;
            l:*) mkdir -p "$dest${path%/*}" && ln -sfn "${before[$path]#l:}" "$dest$path" || failed=1 ;;
            f:*) command install -Dm644 "$dir/saved/${path##*/}" "$dest$path" || failed=1 ;;
        esac
    done
    for i in "${!names[@]}"; do
        [[ $load == yes && ${was[i]} == yes && ${verdict[${files[i]}]:-} != keep ]] || continue
        if [[ $why != abort && ${now[i]} == yes ]] && ! loaded "${names[i]}"; then
            echo "${names[i]} was unloaded after the installer run and stays unloaded."
            continue
        fi
        if [[ -e $dest$base/disable/${files[i]##*/} || -L $dest$base/disable/${files[i]##*/} ]]; then continue; fi
        if kept "$dir/loaded" "${names[i]}"; then
            exact+=("${names[i]}")
            continue
        fi
        file=$dest${files[i]}
        [[ -f $file ]] || file=$dir/saved/${files[i]##*/}
        apparmor_parser -r -T "$file" || { echo "Failed to load ${names[i]}" >&2; failed=1; continue; }
        if [[ -n $(differs "$dir/loaded" "${names[i]}") ]]; then
            echo "${names[i]} was loaded from its file, which differs from the policy loaded before the change." >&2
        fi
    done
    if (( ${#exact[@]} )); then putback "$dir/loaded" "${exact[@]}" || failed=1; fi
    if [[ -f $manifest ]]; then
        local -A lines=()
        while read -r a b c; do lines[$c]="$a $b"; done <"$manifest"
        for c in "${entries[@]}"; do
            read -r path a b <<<"$c"
            [[ ${verdict[$path]:-} != keep ]] || continue
            if [[ $a == - ]]; then unset "lines[$path]"; else lines[$path]="$a $b"; fi
        done
        for path in "${!lines[@]}"; do printf '%s %s\n' "${lines[$path]}" "$path"; done |
            sort -k3 >"$manifest.new" && chmod --reference="$manifest" "$manifest.new" &&
            mv "$manifest.new" "$manifest" || failed=1
    fi
    for path in "${paths[@]}"; do
        [[ ${verdict[$path]} != revert || $(state "$path") == "${before[$path]}" ]] ||
            { echo "$path does not read back as restored" >&2; failed=1; }
    done
    if (( failed )); then
        echo "The earlier profile state is not complete. Its record stays in $dir." >&2
        echo 'Correct the cause and run: profile-set.sh restore' >&2
        return 1
    fi
    rm -rf -- "$dir"
}

restore() {
    local dir=$store why=restore
    [[ -n $dest || $EUID == 0 ]] || { echo 'Run as root' >&2; return 1; }
    [[ -n $dest ]] || load=yes
    if [[ -f $store.new/changes ]]; then dir=$store.new why=abort; fi
    if [[ ! -f $dir/changes ]]; then
        echo 'No earlier profile state is recorded. Nothing was changed.' >&2
        return 1
    fi
    if [[ $load == yes ]] && ! command -v apparmor_parser >/dev/null; then
        echo 'apparmor_parser is missing. Nothing was changed.' >&2
        return 1
    fi
    if [[ $load == yes && ! -r $kernel ]]; then
        echo "Cannot read $kernel. Nothing was changed." >&2
        return 1
    fi
    if [[ -z $dest ]]; then
        local -a names=()
        mapfile -t names < <(awk '$1 == "label" { print $2 }' "$dir/changes")
        record_begin profile-restore "${names[@]}" ||
            { echo 'Not started, because it cannot be recorded. Nothing was changed.' >&2; return 1; }
        trap 'record_end $? mismatch' EXIT
        trap 'exit 1' INT TERM HUP
    fi
    undo "$dir" "$why"
    record_end 0 confirmed
    trap - EXIT INT TERM HUP
    echo 'Restored the profile state from before the recorded installer run.'
}

# A file that differs from what the installer recorded holds someone's text.
keep_edit() {
    local name=$1 new=$2 path=$base/tungral.$1 current recorded sum saved
    [[ -f $dest$path && ! -L $dest$path ]] || return 0
    current=$(state "$path")
    recorded=$([[ ! -f $manifest ]] || awk -v p="$path" '$1 == "f" && $3 == p { print "f:" $2 }' "$manifest")
    [[ $current != "$recorded" && $current != "$new" ]] || return 0
    sum=${current#f:}
    saved=/etc/tungral/saved-profiles/tungral.$name.${sum:0:12}
    command install -Dm644 "$dest$path" "$dest$saved"
    echo "$path differs from the installed version. Its text is saved in $saved."
    echo "Put lasting changes into $base/local/$(label "$name"), which the installer does not touch."
}

apply() {
    local disable_xorg=no enable_xorg=no source item name path after
    while [[ ${1:-} == --* ]]; do
        case $1 in
            --load) load=yes ;;
            --disable-xorg) disable_xorg=yes ;;
            --enable-xorg) enable_xorg=yes ;;
            *) usage ;;
        esac
        shift
    done
    source=${1:-}
    [[ -n $source ]] || usage
    shift
    local -a add=() drop=() unchanged=() written=()
    for item in "$@"; do
        case $item in
            +*) add+=("${item#+}") ;;
            -*) drop+=("${item#-}") ;;
            *) usage ;;
        esac
    done
    if [[ -f $store.new/changes ]]; then
        echo "An earlier run did not finish. Run profile-set.sh restore first. Its record is in $store.new." >&2
        exit 1
    fi
    if [[ $load == yes && ! -r $kernel ]]; then
        echo "Cannot read $kernel. No profile was changed." >&2
        exit 1
    fi

    local -a changes=()
    local changed=no
    note() {
        local before
        before=$(state "$1")
        changes+=("path $1 $before $2")
        [[ $before == "$2" ]] || changed=yes
        if [[ $before == f:* ]]; then cp -- "$dest$1" "$store.new/saved/${1##*/}"; fi
        local line=
        [[ ! -f $manifest ]] || line=$(awk -v p="$1" '$3 == p { print $1 " " $2 }' "$manifest")
        changes+=("manifest $1 ${line:-- -}")
    }
    # A staged tree has no kernel. Its record holds what a boot of that tree would load.
    holds() {
        local present=no off=$dest$base/disable/${2##*/}
        if [[ $load == yes ]]; then
            if loaded "$1"; then present=yes; fi
            [[ $present == "$3" ]] || changed=yes
        elif [[ -f $dest$2 && ! -e $off && ! -L $off ]]; then
            present=yes
        fi
        changes+=("label $1 $2 $present $3")
    }
    rm -rf -- "$store.new"
    mkdir -p "$store.new/saved"
    for name in "${add[@]}"; do
        after=$(digest <"$source/$name")
        keep_edit "$name" "$after"
        if [[ $(state "$base/tungral.$name") == "$after" ]]; then unchanged+=("$name"); else written+=("$name"); fi
        note "$base/tungral.$name" "$after"
        note "$base/disable/tungral.$name" -
        holds "$(label "$name")" "$base/tungral.$name" yes
    done
    for name in "${drop[@]}"; do
        if [[ -f $source/$name ]]; then
            keep_edit "$name" "$(digest <"$source/$name")"
            [[ -f $dest$base/tungral.$name ]] || cp -- "$source/$name" "$store.new/saved/tungral.$name"
        fi
        note "$base/tungral.$name" -
        note "$base/disable/tungral.$name" -
        holds "$(label "$name")" "$base/tungral.$name" no
    done
    if [[ $disable_xorg == yes ]]; then
        note "$base/disable/Xorg" l:../Xorg
        note "$record" "$(digest <<<"$record_text")"
        holds Xorg "$base/Xorg" no
    fi
    local relink=no
    if [[ $enable_xorg == yes ]]; then
        if [[ $(state "$base/disable/Xorg") == l:../Xorg ]]; then
            relink=yes
            note "$base/disable/Xorg" -
            [[ ! -f $dest$base/Xorg ]] || holds Xorg "$base/Xorg" yes
        fi
        note "$record" -
    fi
    if (( ${#changes[@]} )); then printf '%s\n' "${changes[@]}"; fi >"$store.new/changes"

    local -a labels=()
    local line
    for line in "${changes[@]}"; do
        if [[ $line == 'label '* ]]; then read -r _ name _ <<<"$line"; labels+=("$name"); fi
    done
    if [[ $load == yes ]]; then keep "$store.new/loaded" "${labels[@]}"; fi

    if [[ -z $dest ]] && ! record_begin profile-apply "${labels[@]}"; then
        rm -rf -- "$store.new"
        echo 'Not started, because it cannot be recorded. No profile was changed.' >&2
        exit 1
    fi

    # Any exit before the end puts the earlier state back.
    # The trap runs after this function's locals are gone.
    step='writing the profile set'
    abort() {
        trap - EXIT INT TERM HUP
        echo "Profile installation failed while $step. Restoring the earlier profiles." >&2
        if undo "$store.new" abort; then
            echo 'The earlier profile files and loaded profiles are in place again.' >&2
            record_end 1 confirmed
        else
            record_end 1 mismatch
        fi
        exit 1
    }
    trap abort EXIT
    trap 'exit 1' INT TERM HUP

    # Debian's profile is unloaded before ours is loaded, so two never match at once.
    if [[ $disable_xorg == yes ]]; then
        step="disabling Debian's Xorg profile"
        mkdir -p "$dest$base/disable" "$dest${record%/*}"
        ln -s ../Xorg "$dest$base/disable/Xorg"
        echo "$record_text" >"$dest$record"
        if loaded Xorg; then apparmor_parser -R "$dest$base/Xorg"; fi
        echo "Disabled Debian's Xorg profile, which only logs, in favor of tungral.Xorg. --no-system-profiles restores it."
    fi
    # Loaded profiles are replaced in place, so running programs stay confined.
    for name in "${add[@]}"; do
        step="installing tungral.$name"
        command install -Dm644 "$source/$name" "$dest$base/tungral.$name"
        # A withdrawal by `apparmor activate` applied to the earlier text.
        rm -f -- "$dest$base/disable/tungral.$name"
        if [[ $load == yes ]]; then
            step="loading tungral.$name"
            apparmor_parser -r -T "$dest$base/tungral.$name"
        fi
    done
    # Removal comes after every load, because an unloaded profile cannot be given back to a process.
    for name in "${drop[@]}"; do
        step="removing tungral.$name"
        path=$dest$base/tungral.$name
        if loaded "$(label "$name")"; then
            if [[ -f $path ]]; then apparmor_parser -R "$path"; else apparmor_parser -R "$source/$name"; fi
        fi
        rm -f -- "$path" "$dest$base/disable/tungral.$name"
        echo "Removed the tungral.$name profile."
    done
    if [[ $enable_xorg == yes ]]; then
        step="restoring Debian's Xorg profile"
        if [[ $relink == yes ]]; then
            rm -f -- "$dest$base/disable/Xorg"
            if [[ $load == yes && -f $dest$base/Xorg ]]; then apparmor_parser -r "$dest$base/Xorg"; fi
            echo "Restored Debian's Xorg profile."
        fi
        rm -f -- "$dest$record"
    fi
    step='reading the profile set back'
    local readback=confirmed kind a b c d
    for line in "${changes[@]}"; do
        read -r kind a b c d <<<"$line"
        if [[ $kind == path && $(state "$a") != "$c" ]]; then readback=mismatch; fi
        if [[ $kind == label && $load == yes ]]; then
            if [[ ! -r $kernel ]]; then readback=unknown
            elif loaded "$a"; then [[ $d == yes ]] || readback=mismatch
            else [[ $d == no ]] || readback=mismatch; fi
        fi
    done
    step='saving the record of earlier profiles'
    # Unchanged files can still replace a loaded policy that differed from them.
    if [[ $load == yes && -n $(differs "$store.new/loaded" "${labels[@]}") ]]; then changed=yes; fi
    # A run that changed nothing keeps the record of the last run that did.
    if [[ $changed == yes ]]; then
        rm -rf -- "$store"
        mv -- "$store.new" "$store"
    else
        rm -rf -- "$store.new"
    fi
    record_end 0 "$readback"
    trap - EXIT INT TERM HUP
    local -a all=("${add[@]}")
    echo "Unchanged profile files: ${unchanged[*]:-none}"
    echo "New or replaced profile files: ${written[*]:-none}"
    if [[ $load == yes ]]; then echo "Loaded or replaced in the kernel: ${all[*]:-none}"; fi
    echo "Removed profiles: ${drop[*]:-none}"
}

case ${1:-} in
    apply) shift; apply "$@" ;;
    keep | putback | differs)
        (( $# >= 2 )) || usage
        "$@" ;;
    restore)
        shift
        if [[ ${1:-} == --load ]]; then load=yes; shift; fi
        (( $# == 0 )) || usage
        restore ;;
    *) usage ;;
esac
