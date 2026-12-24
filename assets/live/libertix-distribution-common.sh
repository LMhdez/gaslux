#!/bin/bash

# Discover and validate the payload by filesystem capabilities. Distribution
# names are presentation metadata and never select an extraction code path.

distribution_squashfs_path_exists() {
    local rootfs="$1" path="$2"

    # Require the complete listed pathname, not an unrelated prefix/suffix.
    # In -ll output, ordinary files end in the pathname; symlinks instead
    # include "pathname -> destination". A substring grep accepts lookalikes.
    # Consume the full listing so pipefail also notices an unsquashfs error.
    unsquashfs -ll "$rootfs" "$path" 2>/dev/null |
        awk -v expected="squashfs-root/$path" '
            $1 ~ /^-/ && $NF == expected { found = 1 }
            $1 ~ /^l/ && NF >= 3 && $(NF - 2) == expected && $(NF - 1) == "->" {
                found = 1
            }
            END { exit !found }
        '
}

read_distribution_os_release_value() {
    local rootfs="$1" key="$2"

    unsquashfs -cat "$rootfs" etc/os-release 2>/dev/null |
        awk -F= -v expected="$key" '
            $1 == expected {
                value = substr($0, index($0, "=") + 1)
                if (value ~ /^".*"$/ || value ~ /^\047.*\047$/) {
                    value = substr(value, 2, length(value) - 2)
                }
                print value
                exit
            }
        '
}

resolve_distribution_rootfs_or_die() {
    local iso_root="$1" candidate
    local -a candidates=()

    while IFS= read -r -d '' candidate; do
        candidates+=("$candidate")
    done < <(
        find -L "$iso_root" -mindepth 2 -maxdepth 3 -type f \
            -name filesystem.squashfs -print0
    )

    if [ "${#candidates[@]}" -ne 1 ]; then
        echo "Expected exactly one filesystem.squashfs payload, found ${#candidates[@]}" >&2
        return 1
    fi
    printf '%s\n' "${candidates[0]}"
}

assert_distribution_rootfs_compatible_or_die() {
    local rootfs="$1" expected_id="$2" actual_id id_like token compatible=false

    [ -f "$rootfs" ] || {
        echo "Distribution root filesystem is missing: $rootfs" >&2
        return 1
    }
    for required in \
        etc/os-release \
        var/lib/dpkg/status \
        usr/sbin/update-grub \
        usr/sbin/update-initramfs \
        usr/bin/lsinitramfs; do
        distribution_squashfs_path_exists "$rootfs" "$required" || {
            echo "Distribution payload is missing required capability: $required" >&2
            return 1
        }
    done

    actual_id="$(read_distribution_os_release_value "$rootfs" ID)"
    id_like="$(read_distribution_os_release_value "$rootfs" ID_LIKE)"
    [[ "$actual_id" =~ ^[a-z0-9][a-z0-9._-]*$ ]] || {
        echo "Distribution payload has an invalid or missing os-release ID" >&2
        return 1
    }
    [ "$actual_id" = "$expected_id" ] || {
        echo "Distribution identity mismatch: expected $expected_id, found $actual_id" >&2
        return 1
    }

    for token in $actual_id $id_like; do
        case "$token" in
            debian|ubuntu) compatible=true ;;
        esac
    done
    [ "$compatible" = true ] || {
        echo "Distribution payload is not in the Debian/Ubuntu family" >&2
        return 1
    }

    echo "Distribution payload verified: ID=$actual_id ID_LIKE=${id_like:-none} rootfs=$rootfs"
}

# Recheck the pinned ISO and its actual Ubuntu-family payload before any live
# resize, wipefs or mkfs operation. The later verification before extraction is
# intentionally retained to reject media changed after this read-only check.
preflight_legacy_installer_iso_or_die() {
    local iso_path="$1" expected_sha="$2" distribution_id="$3" expected_os_id="$4"
    local mountpoint="/mnt/libertix-iso-preflight" rootfs="" validated=false

    case "$distribution_id:$expected_os_id" in
        mint:linuxmint|zorin:zorin) ;;
        *)
            echo "Legacy ISO preflight rejected an unsupported distribution identity" >&2
            return 2
            ;;
    esac

    verify_file_sha256 "$iso_path" "$expected_sha" || {
        echo "Legacy ISO preflight rejected the installer SHA-256" >&2
        return 1
    }

    mkdir -p "$mountpoint" || return 1
    if findmnt -rn -M "$mountpoint" >/dev/null 2>&1; then
        echo "Legacy ISO preflight mountpoint is already in use" >&2
        return 1
    fi

    if ! mount -t iso9660 -o ro,loop,nosuid,nodev,noexec "$iso_path" "$mountpoint"; then
        echo "Legacy ISO preflight could not mount the installer image read-only" >&2
        return 1
    fi

    if rootfs="$(resolve_distribution_rootfs_or_die "$mountpoint")" &&
        assert_distribution_rootfs_compatible_or_die "$rootfs" "$expected_os_id"; then
        validated=true
    fi

    if ! umount "$mountpoint"; then
        echo "Legacy ISO preflight could not release the installer mount" >&2
        return 1
    fi
    if [ "$validated" != true ]; then
        echo "Legacy ISO preflight rejected the distribution payload" >&2
        return 1
    fi
    echo "Legacy installer ISO and distribution identity verified before Linux partition writes"
}

# Validate an experimental Q4OS 6.x Debian 13 native squashfs rootfs without
# relaxing the legacy Mint/Zorin release gate.
assert_q4os_rootfs_compatible_or_die() {
    local rootfs="$1" actual_id version_id q4os_version required

    [ -f "$rootfs" ] || {
        echo "Q4OS root filesystem is missing: $rootfs" >&2
        return 1
    }
    for required in \
        etc/os-release \
        etc/q4os_version \
        var/lib/dpkg/status \
        usr/sbin/update-grub \
        usr/sbin/update-initramfs \
        usr/bin/lsinitramfs; do
        distribution_squashfs_path_exists "$rootfs" "$required" || {
            echo "Q4OS payload is missing required capability: $required" >&2
            return 1
        }
    done

    actual_id="$(read_distribution_os_release_value "$rootfs" ID)"
    version_id="$(read_distribution_os_release_value "$rootfs" VERSION_ID)"
    [ "$actual_id" = "debian" ] && [ "$version_id" = "13" ] || {
        echo "Q4OS base mismatch: expected debian 13, found ${actual_id:-missing} ${version_id:-missing}" >&2
        return 1
    }

    q4os_version="$(unsquashfs -cat "$rootfs" etc/q4os_version 2>/dev/null | tr -d '\r' | head -n 1 | xargs)"
    [[ "$q4os_version" =~ ^6\.[0-9]+(-deb13u[0-9]+)?$ ]] || {
        echo "Q4OS release marker invalid: ${q4os_version:-missing}" >&2
        return 1
    }

    echo "Q4OS payload verified (experimental lab-only): ID=$actual_id VERSION_ID=$version_id Q4OS=$q4os_version rootfs=$rootfs"
}

assert_nobara_rootfs_compatible_or_die() {
    local rootfs_dir="$1" actual_id version_id required

    [ -d "$rootfs_dir" ] || {
        echo "Nobara root filesystem directory is missing: $rootfs_dir" >&2
        return 1
    }
    for required in \
        etc/os-release \
        usr/sbin/grub2-mkconfig \
        usr/bin/dracut \
        usr/bin/kernel-install; do
        [ -e "$rootfs_dir/$required" ] || {
            echo "Nobara payload is missing required capability: $required" >&2
            return 1
        }
    done
    [ -d "$rootfs_dir/usr/lib/sysimage/rpm" ] || [ -d "$rootfs_dir/var/lib/rpm" ] || {
        echo "Nobara payload is missing RPM database" >&2
        return 1
    }

    actual_id="$(awk -F= '$1=="ID"{gsub(/^["\x27]|["\x27]$/, "", $2); print $2; exit}' "$rootfs_dir/etc/os-release")"
    version_id="$(awk -F= '$1=="VERSION_ID"{gsub(/^["\x27]|["\x27]$/, "", $2); print $2; exit}' "$rootfs_dir/etc/os-release")"
    [ "$actual_id" = "nobara" ] || {
        echo "Nobara identity mismatch: expected nobara, found ${actual_id:-missing}" >&2
        return 1
    }
    echo "Nobara payload verified (experimental lab-only): ID=$actual_id VERSION_ID=${version_id:-unknown} rootfs=$rootfs_dir"
}

verify_nobara_iso_sha256() {
    local iso_path="$1" expected_sha="$2" actual=""

    if [ -f "$iso_path" ]; then
        verify_file_sha256 "$iso_path" "$expected_sha"
        return $?
    fi
    if [ -b "$iso_path" ] && [ -n "${GASLUX_ISO_SOURCE_OVERRIDE:-}" ] \
        && [ "$iso_path" = "$GASLUX_ISO_SOURCE_OVERRIDE" ]; then
        actual="$(sha256sum -- "$iso_path" 2>/dev/null | awk '{print $1}')" || return 1
        [ "$actual" = "$(printf '%s' "$expected_sha" | tr '[:upper:]' '[:lower:]')" ]
        return $?
    fi
    return 1
}

preflight_nobara_installer_iso_or_die() {
    local iso_path="$1" expected_sha="$2" distribution_id="$3" expected_os_id="$4"
    local mountpoint="/mnt/libertix-iso-preflight" validated=false mount_opts="ro,loop,nosuid,nodev,noexec"
    local iso_real="" live_src="" live_parent="" live_fstype="" live_opts="" inspect_dir="$mountpoint" mounted_here=false

    [ "$distribution_id:$expected_os_id" = "nobara:nobara" ] || {
        echo "Nobara ISO preflight rejected an unsupported distribution identity" >&2
        return 2
    }

    verify_nobara_iso_sha256 "$iso_path" "$expected_sha" || {
        echo "Nobara ISO preflight rejected the installer SHA-256" >&2
        return 1
    }

    if [ -b "$iso_path" ] && findmnt -rn -M /run/initramfs/live >/dev/null 2>&1; then
        iso_real="$(basename "$(readlink -f "$iso_path")")"
        live_src="$(findmnt -rn -o SOURCE -M /run/initramfs/live 2>/dev/null || true)"
        live_fstype="$(findmnt -rn -o FSTYPE -M /run/initramfs/live 2>/dev/null || true)"
        live_opts="$(findmnt -rn -o OPTIONS -M /run/initramfs/live 2>/dev/null || true)"
        live_parent="$(lsblk -no PKNAME "$live_src" 2>/dev/null | head -n 1 || true)"
        if [ "$live_fstype" = "iso9660" ] && [[ ",$live_opts," == *",ro,"* ]] \
            && { [ "$(basename "$(readlink -f "$live_src")")" = "$iso_real" ] || [ "$live_parent" = "$iso_real" ]; }; then
            inspect_dir="/run/initramfs/live"
        fi
    fi

    if [ "$inspect_dir" = "$mountpoint" ]; then
        mkdir -p "$mountpoint" || return 1
        if findmnt -rn -M "$mountpoint" >/dev/null 2>&1; then
            echo "Nobara ISO preflight mountpoint is already in use" >&2
            return 1
        fi

        [ -b "$iso_path" ] && mount_opts="ro,nosuid,nodev,noexec"
        if ! mount -t iso9660 -o "$mount_opts" "$iso_path" "$mountpoint"; then
            echo "Nobara ISO preflight could not mount the installer image read-only" >&2
            return 1
        fi
        mounted_here=true
    fi

    if [ -s "$inspect_dir/LiveOS/squashfs.img" ] \
        && [ -s "$inspect_dir/images/pxeboot/vmlinuz" ] \
        && [ -s "$inspect_dir/images/pxeboot/initrd.img" ]; then
        validated=true
    fi

    if [ "$mounted_here" = true ]; then
        if ! umount "$mountpoint"; then
            echo "Nobara ISO preflight could not release the installer mount" >&2
            return 1
        fi
    fi
    if [ "$validated" != true ]; then
        echo "Nobara ISO preflight rejected the LiveOS payload" >&2
        return 1
    fi
    echo "Nobara installer ISO verified before Linux partition writes"
}

