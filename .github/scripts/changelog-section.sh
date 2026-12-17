#!/bin/sh
# Prints CHANGELOG.md's section for one version, without its heading: the
# release job puts it at the top of the GitHub release, which the site's
# "Changelog" link opens. Before 2026-12-16 every release said only how to
# install, so the link showed no change at all.
#
#   .github/scripts/changelog-section.sh v1.42.1 [CHANGELOG.md]
#
# Prints nothing (and exits 0) when the version has no section.
set -eu
version=${1#v}
file=${2:-CHANGELOG.md}
awk -v want="## [$version]" '
  index($0, want) == 1 { inside = 1; next }
  inside && /^## \[/ { exit }
  inside { print }
' "$file" | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}'
