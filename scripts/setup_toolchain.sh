#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "$BASH_SOURCE")/.." && pwd -P)"
JOERN_VERSION=4.0.579
JOERN_SHA256=42ef562ebf6dbd49c1dd17bc49c3657782171fb04543534d34c6599b3d19b7c1
INSTALL_ROOT="${INSTALL_ROOT:-$ROOT/.toolchain/joern}"
CACHE_DIR="${CACHE_DIR:-$ROOT/.cache/toolchain}"
JOERN_PARSE_JVM_ARGS="${JOERN_PARSE_JVM_ARGS:--J-Xmx12G}"
JOERN_SCRIPT_JVM_ARGS="${JOERN_SCRIPT_JVM_ARGS:--J-Xmx12G}"

VERSION_DIR="$INSTALL_ROOT/v$JOERN_VERSION"
JOERN_HOME="$VERSION_DIR/joern-cli"
ARCHIVE="$CACHE_DIR/joern-cli-v$JOERN_VERSION.zip"
URL="https://github.com/joernio/joern/releases/download/v$JOERN_VERSION/joern-cli.zip"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# Java 21 must be installed by the user.
if [[ -z "${JAVA_HOME:-}" ]]; then
    command -v java >/dev/null || die "Install JDK 21 and set JAVA_HOME"
    JAVA_HOME="$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")"
fi
[[ -x "$JAVA_HOME/bin/java" && -x "$JAVA_HOME/bin/javac" ]] || die "JDK 21 is required"
java_version="$("$JAVA_HOME/bin/java" -version 2>&1)"
javac_version="$("$JAVA_HOME/bin/javac" -version 2>&1)"
[[ "$java_version" == *'version "21.'* || "$java_version" == *'version "21"'* ]] || die "Java 21 is required"
[[ "$javac_version" == javac\ 21.* || "$javac_version" == 'javac 21' ]] || die "javac 21 is required"

# Both Make and the qualification runner read plain KEY=value lines.
for value in "$JOERN_HOME" "$JAVA_HOME" "$JOERN_PARSE_JVM_ARGS" "$JOERN_SCRIPT_JVM_ARGS"; do
    [[ "$value" =~ ^[-a-zA-Z0-9_./:+,=]+$ ]] || die "Use paths and JVM arguments without spaces or shell metacharacters"
done

if [[ ! -x "$JOERN_HOME/joern" || ! -x "$JOERN_HOME/joern-parse" ]]; then
    [[ ! -e "$VERSION_DIR" ]] || die "Incomplete installation exists: $VERSION_DIR"
    for cmd in curl unzip sha256sum; do
        command -v "$cmd" >/dev/null || die "$cmd is required"
    done
    mkdir -p "$CACHE_DIR" "$INSTALL_ROOT"
    if ! printf '%s  %s\n' "$JOERN_SHA256" "$ARCHIVE" | sha256sum -c --status; then
        curl -fL --retry 3 "$URL" -o "$ARCHIVE.tmp"
        printf '%s  %s\n' "$JOERN_SHA256" "$ARCHIVE.tmp" | sha256sum -c -
        mv "$ARCHIVE.tmp" "$ARCHIVE"
    fi
    work="$(mktemp -d "$INSTALL_ROOT/.joern-install.XXXXXX")"
    trap 'rm -rf -- "$work"' EXIT
    unzip -q "$ARCHIVE" -d "$work"
    [[ -x "$work/joern-cli/joern" && -x "$work/joern-cli/joern-parse" ]] || die "Invalid Joern archive"
    mv -T "$work" "$VERSION_DIR"
fi

mkdir -p "$ROOT/config"
printf 'JOERN_HOME=%s\nJAVA_HOME=%s\nJOERN_PARSE_JVM_ARGS=%s\nJOERN_SCRIPT_JVM_ARGS=%s\n' \
    "$JOERN_HOME" "$JAVA_HOME" "$JOERN_PARSE_JVM_ARGS" "$JOERN_SCRIPT_JVM_ARGS" \
    > "$ROOT/config/toolchain.env"

printf 'Joern %s ready: %s\n' "$JOERN_VERSION" "$JOERN_HOME"
printf '%s\n%s\n' "$java_version" "$javac_version"
