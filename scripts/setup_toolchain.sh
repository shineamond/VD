#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
JOERN_VERSION="${JOERN_VERSION:-4.0.579}"
JOERN_SHA256="${JOERN_SHA256:-42ef562ebf6dbd49c1dd17bc49c3657782171fb04543534d34c6599b3d19b7c1}"
INSTALL_ROOT="${INSTALL_ROOT:-${ROOT}/.toolchain/joern}"
CACHE_DIR="${CACHE_DIR:-${ROOT}/.cache/toolchain}"

TAG="v${JOERN_VERSION}"
ARCHIVE="${CACHE_DIR}/joern-cli-${TAG}.zip"
VERSION_DIR="${INSTALL_ROOT}/${TAG}"
JOERN_HOME="${VERSION_DIR}/joern-cli"
DOWNLOAD_URL="https://github.com/joernio/joern/releases/download/${TAG}/joern-cli.zip"
OWNER="${SUDO_USER:-${USER:-$(id -un)}}"

log() { printf '[toolchain] %s\n' "$*"; }
die() { printf '[toolchain] ERROR: %s\n' "$*" >&2; exit 1; }

have_java21() {
  command -v java >/dev/null 2>&1 &&
  command -v javac >/dev/null 2>&1 &&
  java -version 2>&1 | head -1 | grep -Eq 'version "21([.]|\")'
}
install_java() {
  if have_java21; then
    log "OpenJDK 21 already available"
    return
  fi
  command -v sudo >/dev/null 2>&1 || die "Java 21 missing and sudo is unavailable"
  log "Installing openjdk-21-jdk with apt"
  sudo apt-get update
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y openjdk-21-jdk
  have_java21 || die "OpenJDK 21 installation did not produce java/javac 21"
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

write_config() {
  cat > "${ROOT}/config/toolchain.env" <<EOF
JOERN_HOME=${JOERN_HOME}
# JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
JOERN_PARSE_JVM_ARGS=-J-Xmx12G
JOERN_SCRIPT_JVM_ARGS=-J-Xmx12G
EOF
}
write_install_manifest() {
  mkdir -p "${ROOT}/manifests"
  ROOT="$ROOT" JOERN_HOME="$JOERN_HOME" JOERN_VERSION="$JOERN_VERSION" \
  JOERN_SHA256="$JOERN_SHA256" INSTALL_ROOT="$INSTALL_ROOT" python3 - <<'PY'
import json, os, platform, subprocess
from datetime import datetime, timezone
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
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "suite_name": "joern_base_golden_v1",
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
out = root / "manifests" / "toolchain_install_v1.json"
out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PY
}


main() {
  command -v curl >/dev/null 2>&1 || die "curl is required"
  command -v unzip >/dev/null 2>&1 || die "unzip is required"
  command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
  install_java
  install_joern
  write_config
  write_install_manifest
  if [[ "${RUN_TESTS:-1}" == "1" ]]; then
    log "Running qualification suite"
    (cd "$ROOT" && make all)
  else
    log "Skipping qualification tests because RUN_TESTS=${RUN_TESTS}"
  fi
  log "Toolchain ready"
  log "JOERN_HOME=${JOERN_HOME}"
  java -version
  javac -version
}

main "$@"
