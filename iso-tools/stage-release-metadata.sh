#!/usr/bin/env bash
set -euo pipefail

channel=$1
tag=$2
commit=$3
input_dir=$4
pages_dir=$5

(cd "$input_dir/isos" && sha256sum -c SHA256SUMS)
python3 iso-tools/prepare-support-artifacts.py \
  --catalog Scripts/config/Libertix.Artifacts.json \
  --source-dir auto_tests/app/filepool \
  --output-dir "$pages_dir"
python3 iso-tools/generate-release-metadata.py \
  --channel "$channel" --tag "$tag" --commit "$commit" \
  --published-at "$(git show -s --format=%cI "$commit")" \
  --bios-iso "$input_dir/isos/gaslux-installer-bios.iso" \
  --uefi-iso "$input_dir/isos/gaslux-installer-uefi.iso" \
  --wpf-zip "$input_dir/wpf/GASLUX-$tag-windows-x64.zip" \
  --aria2-archive "$pages_dir/aria2-64.zip" \
  --ext4-driver "$pages_dir/ext4-win-driver.exe" \
  --grub4dos-loader "$pages_dir/grldr" \
  --grub4dos-mbr "$pages_dir/grldr.mbr" \
  --output-dir "$pages_dir"
