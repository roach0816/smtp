#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_dir=$(dirname -- "$script_dir")
release_version=$(tr -d '[:space:]' < "$repo_dir/VERSION")

if ! printf '%s\n' "$release_version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "VERSION must use MAJOR.MINOR.FIX format" >&2
  exit 1
fi

chart_version=$(awk '$1 == "version:" { print $2; exit }' "$repo_dir/deploy/smtp/Chart.yaml")
app_version=$(awk '$1 == "appVersion:" { gsub(/\"/, "", $2); print $2; exit }' "$repo_dir/deploy/smtp/Chart.yaml")
image_version=$(awk '
  /repository: ghcr.io\/roach0816\/smtp-admin/ { found=1; next }
  found && $1 == "tag:" { gsub(/\"/, "", $2); print $2; exit }
' "$repo_dir/deploy/smtp/values.yaml")

for version_copy in "$chart_version" "$app_version" "$image_version"; do
  if [ "$version_copy" != "$release_version" ]; then
    echo "Release version mismatch: VERSION=$release_version, chart/app/image=$chart_version/$app_version/$image_version" >&2
    exit 1
  fi
done

echo "release version: $release_version"
