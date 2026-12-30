#!/bin/sh
# Linux and macOS installer. Downloads the ready-made program for this computer and sets up
# iitg-connect / iitg-stop / iitg-update / iitg-status. Run it again to update.
#
#   curl -fsSL https://raw.githubusercontent.com/ABHILESH1412/iitg-connect/main/install.sh | sh
#
# BIN_DIR   where to install (default ~/.local/bin)
# IITG_URL  where to download from (default: the latest GitHub release)
set -eu

fail() {
    echo "iitg-connect: $1" >&2
    exit 1
}

# Everything is in a function, so a download of this script that breaks off runs nothing.
main() {
    bin_dir="${BIN_DIR:-$HOME/.local/bin}"
    url="${IITG_URL:-https://github.com/ABHILESH1412/iitg-connect/releases/latest/download}"

    case "$(uname -s)" in
        Linux) os=linux ;;
        Darwin) os=macos ;;
        *) fail "this installer is for Linux and macOS. On Windows, use install.ps1." ;;
    esac
    case "$(uname -m)" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
        *) fail "sorry, there is no ready-made program for $(uname -m) computers." ;;
    esac

    echo "Downloading iitg-connect for $os ($arch)..."
    mkdir -p "$bin_dir"
    new="$bin_dir/.iitg-connect.new"
    trap 'rm -f "$new"' EXIT
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url/iitg-connect-$os-$arch" -o "$new" || fail "download failed. Are you online?"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$new" "$url/iitg-connect-$os-$arch" || fail "download failed. Are you online?"
    else
        fail "curl or wget is needed to download the program."
    fi
    chmod 755 "$new"
    version=$("$new" --version) || fail "the downloaded program does not run on this computer."

    # Updating: the background process has to be restarted to run the new version.
    was_running=no
    if [ -x "$bin_dir/iitg-status" ]; then
        case "$("$bin_dir/iitg-status" </dev/null 2>/dev/null)" in
            Running*)
                was_running=yes
                "$bin_dir/iitg-stop" </dev/null
                ;;
        esac
    fi
    mv -f "$new" "$bin_dir/iitg-connect"
    for cmd in iitg-stop iitg-update iitg-status; do
        ln -sf iitg-connect "$bin_dir/$cmd"
    done
    echo "Installed $version in $bin_dir"

    if [ "$was_running" = yes ]; then
        "$bin_dir/iitg-connect" </dev/null
        return
    fi
    case ":$PATH:" in
        *":$bin_dir:"*) echo "Done! Type iitg-connect to get online." ;;
        *)
            add_to_path
            echo "Done! Open a new terminal and type iitg-connect to get online."
            ;;
    esac
}

# Makes new terminals find the commands.
add_to_path() {
    line="export PATH=\"$bin_dir:\$PATH\""
    case "$(basename "${SHELL:-sh}")" in
        zsh) rc="${ZDOTDIR:-$HOME}/.zshrc" ;;
        bash) if [ "$os" = macos ]; then rc="$HOME/.bash_profile"; else rc="$HOME/.bashrc"; fi ;;
        fish)
            rc="${XDG_CONFIG_HOME:-$HOME/.config}/fish/conf.d/iitg-connect.fish"
            line="fish_add_path \"$bin_dir\""
            mkdir -p "$(dirname "$rc")"
            ;;
        *) rc="$HOME/.profile" ;;
    esac
    if ! grep -qsF "$line" "$rc"; then
        printf '\n# iitg-connect\n%s\n' "$line" >>"$rc"
        echo "Added $bin_dir to your PATH in $rc"
    fi
}

main
