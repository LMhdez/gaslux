#!/usr/bin/env bash
set -euo pipefail

channel=$1
source_commit=$2
metadata=$3
repository=$4
remote=$5

[[ "$channel" = dev || "$channel" = main ]]
[[ "$source_commit" =~ ^[0-9a-f]{40}$ ]]
git init -q "$repository"
heads="$(git -C "$repository" ls-remote --heads "$remote" refs/heads/gh-pages)"
if [[ -n "$heads" ]]; then
  git -C "$repository" fetch --depth=1 "$remote" refs/heads/gh-pages
  git -C "$repository" switch --detach FETCH_HEAD
  existing="$repository/$channel/releases.json"
  if [[ -f "$existing" ]]; then
    previous="$(jq -er '.latest.commit | select(test("^[0-9a-f]{40}$"))' "$existing")"
    git merge-base --is-ancestor "$previous" "$source_commit" || {
      echo "Refusing to replace Pages with an older or unrelated release" >&2
      exit 1
    }
  fi
fi

install -d -m 0755 "$repository/$channel"
for file in aria2-64.zip ext4-win-driver.exe grldr grldr.mbr \
  catalog.json catalog.json.sig releases.json releases.json.sig; do
  install -m 0644 "$metadata/$file" "$repository/$channel/$file"
done
git -C "$repository" add -- "$channel"
if ! git -C "$repository" diff --cached --quiet; then
  git -C "$repository" -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit -m "Publish $channel metadata for $source_commit"
  git -C "$repository" push "$remote" HEAD:refs/heads/gh-pages
fi
