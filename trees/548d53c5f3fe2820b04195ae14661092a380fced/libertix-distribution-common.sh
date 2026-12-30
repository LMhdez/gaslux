#!/bin/bash

# Discover and validate the payload by filesystem capabilities. Distribution
# names are presentation metadata and never select an extraction code path.

distribution_squashfs_path_exists() {
    local rootfs="$1" path="$2"

    unsquashfs -ll "$rootfs" "$path" 2>/dev/null |
        grep -Fq "squashfs-root/$path"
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

detect_distribution_family() {
    local actual_id="$1" id_like="$2" token
    for token in $actual_id $id_like; do
        case "$token" in
            debian|ubuntu|linuxmint|pop|zorin)
                printf '%s\n' "debian"
                return 0
                ;;
            fedora|nobara|rhel)
                printf '%s\n' "fedora"
                return 0
                ;;
            arch|cachyos)
                printf '%s\n' "arch"
                return 0
                ;;
        esac
    done
    return 1
}

resolve_distribution_rootfs_or_die() {
    local iso_root="$1" candidate
    local -a candidates=()

    while IFS= read -r -d '' candidate; do
        candidates+=("$candidate")
    done < <(
        find -L "$iso_root" -mindepth 2 -maxdepth 4 -type f \
            \( -name filesystem.squashfs -o -name airootfs.sfs -o -name squashfs.img -o -name rootfs.img \) \
            -print0
    )

    if [ "${#candidates[@]}" -ne 1 ]; then
        echo "Expected exactly one squashfs/rootfs payload, found ${#candidates[@]}" >&2
        return 1
    fi
    printf '%s\n' "${candidates[0]}"
}

assert_distribution_rootfs_compatible_or_die() {
    local rootfs="$1" expected_id="$2" actual_id id_like family

    [ -f "$rootfs" ] || {
        echo "Distribution root filesystem is missing: $rootfs" >&2
        return 1
    }
    distribution_squashfs_path_exists "$rootfs" etc/os-release || {
        echo "Distribution payload is missing required capability: etc/os-release" >&2
        return 1
    }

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

    family="$(detect_distribution_family "$actual_id" "$id_like" || true)"
    case "$family" in
        debian)
            for required in \
                var/lib/dpkg/status \
                usr/sbin/update-grub \
                usr/sbin/update-initramfs \
                usr/bin/lsinitramfs; do
                distribution_squashfs_path_exists "$rootfs" "$required" || {
                    echo "Distribution payload is missing required capability: $required" >&2
                    return 1
                }
            done
            ;;
        fedora)
            distribution_squashfs_path_exists "$rootfs" usr/bin/rpm || {
                echo "Fedora/Nobara payload is missing required capability: usr/bin/rpm" >&2
                return 1
            }
            if ! distribution_squashfs_path_exists "$rootfs" usr/sbin/grub2-mkconfig && \
               ! distribution_squashfs_path_exists "$rootfs" usr/bin/grub2-mkconfig; then
                echo "Fedora/Nobara payload is missing required capability: grub2-mkconfig" >&2
                return 1
            fi
            ;;
        arch)
            distribution_squashfs_path_exists "$rootfs" usr/bin/pacman || {
                echo "Arch/CachyOS payload is missing required capability: usr/bin/pacman" >&2
                return 1
            }
            if ! distribution_squashfs_path_exists "$rootfs" usr/bin/grub-mkconfig && \
               ! distribution_squashfs_path_exists "$rootfs" usr/bin/mkinitcpio; then
                echo "Arch/CachyOS payload is missing required capability: grub-mkconfig/mkinitcpio" >&2
                return 1
            fi
            ;;
        *)
            echo "Distribution payload family is not supported: ID=$actual_id ID_LIKE=${id_like:-none}" >&2
            return 1
            ;;
    esac

    echo "Distribution payload verified: ID=$actual_id ID_LIKE=${id_like:-none} family=$family rootfs=$rootfs"
}
