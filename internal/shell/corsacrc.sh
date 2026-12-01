#!/bin/bash
# Post-login shell init for Corsac.
#
# Sourced as bash --init-file in the interactive `corsac shell`. It wires the
# session to the local Corsac transfer server and defines helpers to move files
# between the remote host and your Corsac machine:
#
#     xlf              List files staged on your Corsac machine
#     xdl <file>       Download a staged file to the remote host
#     xul <path>       Send a file or directory back to Corsac
#
# The server listens on 127.0.0.1:{{PORT}} (reached over an SSH remote forward)
# and authenticates every request with a per-session bearer token.

# shellcheck disable=all
_CORSAC_PORT={{PORT}}
if [ -n "${CORSAC_TRANSFER_TOKEN:-}" ]; then
    _CORSAC_TOKEN="${CORSAC_TRANSFER_TOKEN}"
    unset CORSAC_TRANSFER_TOKEN
fi
: "${_CORSAC_TOKEN:?Missing Corsac session transfer token}"
declare -rx _CORSAC_TOKEN
export _CORSAC_PORT
_CORSAC_BASE="http://127.0.0.1:${_CORSAC_PORT}"
_CORSAC_AUTH_HEADER="Authorization: Bearer ${_CORSAC_TOKEN}"
export _CORSAC_BASE _CORSAC_AUTH_HEADER

# URL-encode a string in pure bash so filenames with spaces or special
# characters reach the server intact.
_urlencode() {
    local string="${1}" strlen=${#string} encoded="" pos c o
    for (( pos=0; pos<strlen; pos++ )); do
        c=${string:$pos:1}
        case "$c" in
            [a-zA-Z0-9.~_-]) encoded="${encoded}${c}" ;;
            *) printf -v o '%%%02x' "'$c"; encoded="${encoded}${o}" ;;
        esac
    done
    printf '%s' "${encoded}"
}

# List files staged on the Corsac machine.
xlf() {
    if command -v curl >/dev/null 2>&1; then
        command curl -fsS -H "${_CORSAC_AUTH_HEADER}" "${_CORSAC_BASE}/list" || echo "Error: transfer server not available"
    elif command -v wget >/dev/null 2>&1; then
        command wget -q -O - --header="${_CORSAC_AUTH_HEADER}" "${_CORSAC_BASE}/list" || echo "Error: transfer server not available"
    else
        echo "Error: curl or wget required"
        return 1
    fi
}

# Download a staged file to the remote host. Auto-extracts .tar.gz / .tgz.
# Usage: xdl <filename> [dest]
xdl() {
    if [ -z "$1" ]; then
        echo "Usage: xdl <filename> [dest]"
        return 2
    fi
    command -v curl >/dev/null 2>&1 || { echo "Error: curl required for download"; return 1; }

    local filename="$1" dest="${2:-$(basename "$1")}" encoded
    encoded=$(_urlencode "$filename")
    echo "[+] Downloading: $filename -> $dest"
    if command curl -f# -H "${_CORSAC_AUTH_HEADER}" -o "$dest" "${_CORSAC_BASE}/${encoded}"; then
        if [[ "$dest" == *.tar.gz || "$dest" == *.tgz ]]; then
            echo "[+] Extracting archive..."
            if tar xzf "$dest" && rm -f "$dest"; then
                echo "[done] downloaded and extracted"
            else
                echo "[warn] extraction failed, archive saved as: $dest"
            fi
        else
            echo "[done] downloaded: $dest"
        fi
    else
        echo "[fail] download failed"
        return 1
    fi
}

# Send a file or directory back to Corsac. Directories are archived as tar.gz
# before upload. Usage: xul <path> [dest_name]
xul() {
    if [ -z "$1" ]; then
        echo "Usage: xul <file|directory> [dest_name]"
        return 2
    fi
    command -v curl >/dev/null 2>&1 || { echo "Error: curl required for upload"; return 1; }

    local path="$1" dest_name="$2"
    [ -e "$path" ] || { echo "Error: path not found: $path"; return 1; }

    if [ -d "$path" ]; then
        local tmp archive name encoded
        tmp=$(mktemp -d) || { echo "Error: could not create temp directory"; return 1; }
        name="${dest_name:-$(basename "$path").tar.gz}"
        [[ "$name" == *.tar.gz || "$name" == *.tgz ]] || name="${name}.tar.gz"
        archive="${tmp}/${name}"
        if ! tar czf "$archive" -C "$(dirname "$path")" "$(basename "$path")"; then
            echo "[fail] could not archive directory"
            rm -rf "$tmp"
            return 1
        fi
        encoded=$(_urlencode "$name")
        echo "[+] Uploading: $name"
        if command curl -f# -H "${_CORSAC_AUTH_HEADER}" -T "$archive" "${_CORSAC_BASE}/${encoded}"; then
            echo "[done] uploaded: $name"
        else
            echo "[fail] upload failed"
            rm -rf "$tmp"
            return 1
        fi
        rm -rf "$tmp"
    else
        local name encoded
        name="${dest_name:-$(basename "$path")}"
        encoded=$(_urlencode "$name")
        echo "[+] Uploading: $path -> $name"
        if command curl -f# -H "${_CORSAC_AUTH_HEADER}" -T "$path" "${_CORSAC_BASE}/${encoded}"; then
            echo "[done] uploaded: $path as $name"
        else
            echo "[fail] upload failed"
            return 1
        fi
    fi
}

if [ -r "${HOME}/.bashrc" ]; then
    # shellcheck disable=SC1090
    . "${HOME}/.bashrc" 2>/dev/null
fi
