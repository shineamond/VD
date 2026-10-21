#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
JOERN_VERSION="${JOERN_VERSION:-4.0.579}"
JOERN_SHA256="${JOERN_SHA256:-42ef562ebf6dbd49c1dd17bc49c3657782171fb04543534d34c6599b3d19b7c1}"
INSTALL_ROOT="${INSTALL_ROOT:-${ROOT}/.toolchain/joern}"
CACHE_DIR="${CACHE_DIR:-${ROOT}/.cache/toolchain}"
INSTALL_JAVA="${INSTALL_JAVA:-1}"
WRITE_CONFIG="${WRITE_CONFIG:-1}"
WRITE_INSTALL_MANIFEST="${WRITE_INSTALL_MANIFEST:-1}"
INSTALL_MANIFEST_OUT="${INSTALL_MANIFEST_OUT:-${ROOT}/artifacts/toolchain_install.json}"
# Joern and Statement qualification is available via make qualification; opt in with RUN_TESTS=1.
RUN_TESTS="${RUN_TESTS:-0}"
JOERN_PARSE_JVM_ARGS="${JOERN_PARSE_JVM_ARGS:--J-Xmx12G}"
JOERN_SCRIPT_JVM_ARGS="${JOERN_SCRIPT_JVM_ARGS:--J-Xmx12G}"

TAG="v${JOERN_VERSION}"
ARCHIVE="${CACHE_DIR}/joern-cli-${TAG}.zip"
VERSION_DIR="${INSTALL_ROOT}/${TAG}"
JOERN_HOME="${VERSION_DIR}/joern-cli"
DOWNLOAD_URL="https://github.com/joernio/joern/releases/download/${TAG}/joern-cli.zip"
OWNER="${SUDO_USER:-${USER:-$(id -un)}}"

log() { printf '[toolchain] %s\n' "$*"; }
die() { printf '[toolchain] ERROR: %s\n' "$*" >&2; exit 1; }
require_command() {
  command -v "$1" >/dev/null 2>&1 || die "$1 is required"
}
require_bool() {
  case "$2" in
    0|1) ;;
    *) die "$1 must be 0 or 1, got: $2" ;;
  esac
}

have_java21() {
  command -v java >/dev/null 2>&1 &&
  command -v javac >/dev/null 2>&1 &&
  java -version 2>&1 | head -1 | grep -Eq 'version "21([.]|\")'
}
install_java() {
  if have_java21; then
    log "Java 21 already available"
    return
  fi
  command -v sudo >/dev/null 2>&1 || die "Java 21 missing and sudo is unavailable"
  command -v apt-get >/dev/null 2>&1 || \
    die "Java 21 missing and automatic installation only supports apt; install Java 21 externally and rerun with INSTALL_JAVA=0"
  log "Installing openjdk-21-jdk with apt"
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y openjdk-21-jdk
  have_java21 || die "Java installation did not produce java/javac 21"
}

download_joern() {
  mkdir -p "$CACHE_DIR"
  if [[ -f "$ARCHIVE" ]]; then
    if printf '%s  %s\n' "$JOERN_SHA256" "$ARCHIVE" | sha256sum -c - >/dev/null 2>&1; then
      log "Using verified cached archive: $ARCHIVE"
      return
    fi
    log "Cached archive checksum mismatch; downloading again"
    rm -f "$ARCHIVE"
  fi
  curl -fL --retry 3 --retry-delay 2 "$DOWNLOAD_URL" -o "${ARCHIVE}.tmp"
  mv "${ARCHIVE}.tmp" "$ARCHIVE"
  printf '%s  %s\n' "$JOERN_SHA256" "$ARCHIVE" | sha256sum -c -
}
install_joern() {
  if [[ -x "${JOERN_HOME}/joern" && -x "${JOERN_HOME}/joern-parse" ]]; then
    log "Joern ${TAG} already installed at ${JOERN_HOME}"
    return
  fi
  download_joern
  rm -rf "$VERSION_DIR"
  mkdir -p "$VERSION_DIR"
  unzip -q "$ARCHIVE" -d "$VERSION_DIR"
  [[ -x "${JOERN_HOME}/joern" ]] || die "Missing ${JOERN_HOME}/joern after extraction"
  [[ -x "${JOERN_HOME}/joern-parse" ]] || die "Missing ${JOERN_HOME}/joern-parse after extraction"

  if [[ "$INSTALL_ROOT" == /opt/* ]]; then
    command -v sudo >/dev/null 2>&1 || die "sudo required for /opt installation"
    sudo chown -R "$OWNER":"$(id -gn "$OWNER")" "$VERSION_DIR"
  fi
}

detect_java_home() {
  local java_bin
  java_bin="$(readlink -f "$(command -v java)")"
  dirname "$(dirname "$java_bin")"
}
write_config() {
  local java_home_detected
  java_home_detected="${JAVA_HOME:-$(detect_java_home)}"
  mkdir -p "${ROOT}/config"
  cat > "${ROOT}/config/toolchain.env" <<EOF
JOERN_HOME=${JOERN_HOME}
JAVA_HOME=${java_home_detected}
JOERN_PARSE_JVM_ARGS=${JOERN_PARSE_JVM_ARGS}
JOERN_SCRIPT_JVM_ARGS=${JOERN_SCRIPT_JVM_ARGS}
EOF
}
write_install_manifest() {
  ROOT="$ROOT" JOERN_HOME="$JOERN_HOME" JOERN_VERSION="$JOERN_VERSION" \
  JOERN_SHA256="$JOERN_SHA256" INSTALL_ROOT="$INSTALL_ROOT" \
  INSTALL_MANIFEST_OUT="$INSTALL_MANIFEST_OUT" python3 - <<'PY'
import json, os, platform, subprocess
from pathlib import Path

def cmd(args):
    p = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, check=False)
    return {"returncode": p.returncode, "output": p.stdout.strip()}

root = Path(os.environ["ROOT"])
joern_home = Path(os.environ["JOERN_HOME"])
def repo_relative(path: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return "external"

data = {
    "schema_version": 1,
    "manifest_type": "toolchain_install",
    "joern": {
        "version": os.environ["JOERN_VERSION"],
        "home": repo_relative(joern_home),
        "release_asset_sha256": os.environ["JOERN_SHA256"],
        "plugins_updated": False,
    },
    "java": cmd(["java", "-version"]),
    "javac": cmd(["javac", "-version"]),
    "platform": platform.platform(),
    "architecture": platform.machine(),
    "install_root": repo_relative(Path(os.environ["INSTALL_ROOT"])),
}
for name in ("joern", "joern-parse", "c2cpg.sh"):
    path = joern_home / name
    if path.exists():
        data["joern"][f"{name}_sha256"] = cmd(["sha256sum", str(path)])["output"].split()[0]
out = Path(os.environ["INSTALL_MANIFEST_OUT"])
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}


main() {
  require_bool INSTALL_JAVA "$INSTALL_JAVA"
  require_bool WRITE_CONFIG "$WRITE_CONFIG"
  require_bool WRITE_INSTALL_MANIFEST "$WRITE_INSTALL_MANIFEST"
  require_bool RUN_TESTS "$RUN_TESTS"
  require_command curl
  require_command unzip
  require_command sha256sum
  if [[ "$WRITE_CONFIG" == "1" ]]; then
    require_command readlink
  fi
  if [[ "$WRITE_INSTALL_MANIFEST" == "1" ]]; then
    require_command python3
  fi
  if [[ "$RUN_TESTS" == "1" ]]; then
    require_command make
  fi

  if [[ "$INSTALL_JAVA" == "1" ]]; then
    install_java
  else
    have_java21 || die "Java 21 is required when INSTALL_JAVA=0"
    log "Using preinstalled Java 21 because INSTALL_JAVA=0"
  fi
  install_joern
  if [[ "$WRITE_CONFIG" == "1" ]]; then
    write_config
  else
    log "Skipping config generation because WRITE_CONFIG=0"
  fi
  if [[ "$WRITE_INSTALL_MANIFEST" == "1" ]]; then
    write_install_manifest
  else
    log "Skipping install manifest because WRITE_INSTALL_MANIFEST=0"
  fi
  if [[ "$RUN_TESTS" == "1" ]]; then
    log "Running Joern and Statement qualification (RUN_TESTS=1)"
    (cd "$ROOT" && make qualification)
  else
    log "Skipping qualification tests because RUN_TESTS=${RUN_TESTS}"
  fi
  log "Toolchain ready"
  log "JOERN_HOME=${JOERN_HOME}"
  java -version
  javac -version
}

main "$@"
