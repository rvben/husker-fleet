#!/usr/bin/env bash
# Turn a trusted Linux rootfs into a sandbox or direct job image: a copy with
# the Husker Fleet image marker and an unprivileged user. The source is not modified.
set -euo pipefail
umask 077

if [[ $# -ne 5 ]]; then
    echo "Usage: $0 SOURCE.ext4 SOURCE_SHA256 OUTPUT.ext4 IMAGE_MARKER USER" >&2
    exit 2
fi
[[ $(uname -s) == Linux && $EUID -eq 0 ]] || { echo 'Requires a Linux host and root for the loop mount.' >&2; exit 1; }
for tool in realpath sha256sum cp mount umount mktemp chroot losetup e2fsck; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done
source_image=$(realpath -- "$1")
output=$(realpath -m -- "$3")
marker=$4
user=$5
[[ -f $source_image && ! -L $1 ]] || { echo 'Source must be a regular, non-symlink file.' >&2; exit 1; }
[[ $2 =~ ^[0-9a-f]{64}$ ]] || { echo 'Expected an explicit lowercase SHA-256 digest.' >&2; exit 1; }
[[ $marker =~ ^[a-z0-9][a-z0-9._-]{0,63}$ ]] || { echo 'Image marker must be a short lowercase identifier.' >&2; exit 1; }
[[ $user =~ ^[a-z_][a-z0-9_-]{0,31}$ && $user != root ]] || { echo 'User must be a valid, non-root account name.' >&2; exit 1; }
[[ ! -e $output && ! -L $output && -d $(dirname -- "$output") ]] || { echo 'Output must not exist; create its parent directory first.' >&2; exit 1; }
[[ -z $(losetup -j "$source_image") ]] || { echo 'Refusing an image attached to a loop device.' >&2; exit 1; }
printf '%s  %s\n' "$2" "$source_image" | sha256sum --check --status

candidate=$(mktemp "$(dirname -- "$output")/.fleet-sandbox-image.XXXXXX")
mountpoint=$(mktemp -d)
cleanup() {
    status=$?
    trap - EXIT
    if mountpoint -q "$mountpoint"; then
        umount "$mountpoint" || status=1
    fi
    rmdir "$mountpoint" || status=1
    rm -f -- "$candidate"
    exit "$status"
}
trap cleanup EXIT

cp --sparse=always -- "$source_image" "$candidate"
mount -o loop "$candidate" "$mountpoint"

# Husker Fleet boots the image from its path, so the image needs an init system of
# its own. A rootfs imported from an OCI image uses the Husker agent as init,
# which only works through its catalog entry: booted from a path, the guest
# reports ready and then cannot start any command.
init=$(chroot "$mountpoint" /usr/bin/readlink -e /sbin/init) || { echo 'The image has no /sbin/init; use a bootable rootfs.' >&2; exit 1; }
[[ ${init##*/} != husker-agent ]] || { echo 'The image is an OCI import without an init system; use a bootable rootfs.' >&2; exit 1; }
# Husker Fleet starts every command with this exact path.
chroot "$mountpoint" /usr/bin/test -x /usr/sbin/runuser || { echo 'The image has no /usr/sbin/runuser (install util-linux).' >&2; exit 1; }
# A command's environment is set with this exact path.
chroot "$mountpoint" /usr/bin/test -x /usr/bin/env || { echo 'The image has no /usr/bin/env.' >&2; exit 1; }
# Files written through the API are handed to the user with this exact path.
chroot "$mountpoint" /usr/bin/test -x /bin/chown || { echo 'The image has no /bin/chown.' >&2; exit 1; }
if ! chroot "$mountpoint" /usr/bin/id -u "$user" >/dev/null 2>&1; then
    chroot "$mountpoint" /usr/sbin/useradd --create-home --shell /bin/sh "$user"
fi
[[ $(chroot "$mountpoint" /usr/bin/id -u "$user") -ne 0 ]] || { echo 'The user must not be root.' >&2; exit 1; }
printf '%s\n' "$marker" >"$mountpoint/etc/runner-fleet-image"
chmod 0644 "$mountpoint/etc/runner-fleet-image"

umount "$mountpoint"
e2fsck -fn "$candidate" >/dev/null
chmod 0644 "$candidate"
# The output appears only once it is complete, and never replaces a file.
ln -- "$candidate" "$output"
sha256sum -- "$output"
