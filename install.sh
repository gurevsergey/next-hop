#!/bin/sh
# Builds hop and copies it with its fish completions into the current user's home.
set -eu
here=$(cd "$(dirname "$0")" && pwd)

command -v cargo >/dev/null 2>&1 || { echo "error: cargo not found — install Rust first" >&2; exit 1; }
cargo build --release --locked --manifest-path "$here/Cargo.toml"

install -Dm755 "$here/target/release/hop" "$HOME/.local/bin/hop"
echo "installed $HOME/.local/bin/hop"

if command -v fish >/dev/null 2>&1; then
    install -Dm644 "$here/completions/hop.fish" "$HOME/.config/fish/completions/hop.fish"
    echo "installed fish completions"
fi

[ -x /usr/bin/sing-box ] || echo "warning: /usr/bin/sing-box not found — install sing-box first" >&2
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) echo "warning: $HOME/.local/bin is not in PATH" >&2 ;;
esac
echo "next: hop sub <url> && hop update"
