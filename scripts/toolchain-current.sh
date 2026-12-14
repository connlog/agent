#!/bin/sh
# The agent's Rust is pinned in rust-toolchain.toml so every machine and the
# release build the same thing, and kept on the newest stable (owner,
# 2026-12-14). This fails `pnpm agent:check` while a newer stable is out, so
# the next agent change moves the pin and fixes what its Clippy finds, before
# a release meets it. Offline, it says so and lets the check go on.
set -eu

cd "$(dirname "$0")/.."
pinned=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
manifest=https://static.rust-lang.org/dist/channel-rust-stable.toml

if ! stable=$(curl -fsS --max-time 10 "$manifest" | sed -n '/^\[pkg\.rust\]$/,/^\[/s/^version = "\([0-9.]*\) .*/\1/p' | head -n 1) || [ -z "$stable" ]; then
    echo "toolchain-current: could not read the newest stable Rust; pin $pinned not checked" >&2
    exit 0
fi

highest=$(printf '%s\n%s\n' "$pinned" "$stable" | sort -V | tail -n 1)
if [ "$highest" != "$pinned" ]; then
    echo "toolchain-current: Rust $stable is out; apps/agent/rust-toolchain.toml pins $pinned." >&2
    echo "  Set channel = \"$stable\" there, run pnpm agent:check again and fix what it finds." >&2
    exit 1
fi
echo "toolchain-current: Rust $pinned, the newest stable"
