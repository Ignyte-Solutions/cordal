#!/usr/bin/env bash
set -euo pipefail

version="0.0.0"
target=""
binary_dir="target/release"
out_dir="release/dist"
allow_unsigned="false"
sign_command=""
source_revision="${CORDAL_RELEASE_SOURCE_REVISION:-}"

usage() {
  cat >&2 <<'USAGE'
Usage: scripts/package-release.sh --version <version> --target <rust-target> [options]

Options:
  --binary-dir <dir>      Directory containing cordal and cordal-daemon binaries.
  --out-dir <dir>         Output directory for archive, manifest, and SHA256SUMS.
  --source-revision <sha> Source revision used to build the release artifacts.
  --sign-command <path>   Executable release signer. Receives CORDAL_SIGNING_* env vars.
  --allow-unsigned        Required for staging/test artifacts when no signer is provided.
  -h, --help              Show this help.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      version="${2:-}"
      shift 2
      ;;
    --target)
      target="${2:-}"
      shift 2
      ;;
    --binary-dir)
      binary_dir="${2:-}"
      shift 2
      ;;
    --out-dir)
      out_dir="${2:-}"
      shift 2
      ;;
    --source-revision)
      source_revision="${2:-}"
      shift 2
      ;;
    --sign-command)
      sign_command="${2:-}"
      shift 2
      ;;
    --allow-unsigned)
      allow_unsigned="true"
      shift
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 2
      ;;
  esac
done

if [[ -z "$target" ]]; then
  echo "--target is required" >&2
  usage
  exit 2
fi

if [[ ! "$version" =~ ^[A-Za-z0-9._+-]+$ ]]; then
  echo "Version may only contain letters, numbers, dot, underscore, plus, and hyphen" >&2
  exit 2
fi

if [[ ! "$target" =~ ^[A-Za-z0-9._+-]+$ ]]; then
  echo "Target may only contain letters, numbers, dot, underscore, plus, and hyphen" >&2
  exit 2
fi

if [[ -n "$sign_command" && "$allow_unsigned" == "true" ]]; then
  echo "Use either --sign-command or --allow-unsigned, not both." >&2
  exit 2
fi

if [[ -z "$sign_command" && "$allow_unsigned" != "true" ]]; then
  echo "Refusing unsigned release package. Pass --allow-unsigned for staging/test artifacts." >&2
  exit 1
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "$source_revision" ]]; then
  if source_revision="$(git -C "$repo_root" rev-parse --verify HEAD 2>/dev/null)"; then
    :
  else
    echo "--source-revision is required when git HEAD is unavailable. Pass --source-revision or set CORDAL_RELEASE_SOURCE_REVISION." >&2
    exit 2
  fi
fi
if [[ ! "$source_revision" =~ ^[A-Fa-f0-9]{7,64}$ ]]; then
  echo "Source revision must be a 7-64 character hex revision." >&2
  exit 2
fi
binary_dir="$(cd "$binary_dir" && pwd)"
out_dir_abs="$(mkdir -p "$out_dir" && cd "$out_dir" && pwd)"
sign_command_name=""
if [[ -n "$sign_command" ]]; then
  if [[ ! -x "$sign_command" ]]; then
    echo "Signing command is not executable: $sign_command" >&2
    exit 2
  fi
  sign_command_abs="$(cd "$(dirname "$sign_command")" && pwd)/$(basename "$sign_command")"
  sign_command_name="$(basename "$sign_command_abs")"
fi
package_name="cordal-${version}-${target}"
archive_name="${package_name}.tar.gz"
manifest_name="${package_name}.manifest.json"
tmp_root="$(mktemp -d)"
trap 'rm -rf "$tmp_root"' EXIT

if [[ "$target" == *windows* ]]; then
  cli_binary="cordal.exe"
  daemon_binary="cordal-daemon.exe"
else
  cli_binary="cordal"
  daemon_binary="cordal-daemon"
fi

for required in "$binary_dir/$cli_binary" "$binary_dir/$daemon_binary"; do
  if [[ ! -f "$required" ]]; then
    echo "Required binary not found: $required" >&2
    exit 1
  fi
done

stage="$tmp_root/$package_name"
mkdir -p "$stage/bin" "$stage/install/macos" "$stage/install/linux" "$stage/install/windows" "$stage/scripts"

install -m 0755 "$binary_dir/$cli_binary" "$stage/bin/$cli_binary"
install -m 0755 "$binary_dir/$daemon_binary" "$stage/bin/$daemon_binary"
install -m 0644 "$repo_root/install/macos/cordal.plist" "$stage/install/macos/cordal.plist"
install -m 0644 "$repo_root/install/macos/cordal-url-handler.plist" "$stage/install/macos/cordal-url-handler.plist"
install -m 0644 "$repo_root/install/linux/cordal.service" "$stage/install/linux/cordal.service"
install -m 0644 "$repo_root/install/linux/cordal-url-handler.desktop" "$stage/install/linux/cordal-url-handler.desktop"
install -m 0644 "$repo_root/install/windows/cordal-service.xml" "$stage/install/windows/cordal-service.xml"
install -m 0644 "$repo_root/install/windows/cordal-url-handler.reg" "$stage/install/windows/cordal-url-handler.reg"
install -m 0755 "$repo_root/scripts/install-cordal.sh" "$stage/scripts/install-cordal.sh"
install -m 0644 "$repo_root/scripts/install-cordal.ps1" "$stage/scripts/install-cordal.ps1"

expected_package_files=(
  "README.txt"
  "bin/$cli_binary"
  "bin/$daemon_binary"
  "install/macos/cordal.plist"
  "install/macos/cordal-url-handler.plist"
  "install/linux/cordal.service"
  "install/linux/cordal-url-handler.desktop"
  "install/windows/cordal-service.xml"
  "install/windows/cordal-url-handler.reg"
  "scripts/install-cordal.sh"
  "scripts/install-cordal.ps1"
)

json_string() {
  node -e 'process.stdout.write(JSON.stringify(process.argv[1]));' "$1"
}

json_file_compact() {
  node -e 'const fs = require("node:fs"); process.stdout.write(JSON.stringify(JSON.parse(fs.readFileSync(process.argv[1], "utf8"))));' "$1"
}

validate_signing_evidence() {
  node - "$1" "$version" "$target" "$source_revision" "bin/$cli_binary" "bin/$daemon_binary" <<'NODE'
const fs = require("node:fs");

const [evidencePath, expectedVersion, expectedTarget, expectedSourceRevision, expectedCli, expectedDaemon] =
  process.argv.slice(2);
const expectedSignedFiles = [expectedCli, expectedDaemon].sort();

function expectedPlatform(target) {
  if (target.includes("apple-darwin")) return "macos";
  if (target.includes("windows")) return "windows";
  if (target.includes("linux")) return "linux";
  return null;
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim().length > 0;
}

let evidence;
try {
  evidence = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
} catch (error) {
  console.error(`Signing evidence is not valid JSON: ${error.message}`);
  process.exit(1);
}

const errors = [];
const platform = expectedPlatform(expectedTarget);

if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) {
  errors.push("evidence must be a JSON object");
} else {
  if (evidence.schemaVersion !== 1) {
    errors.push("schemaVersion must be 1");
  }

  if (evidence.version !== expectedVersion) {
    errors.push(`version must match package version ${expectedVersion}`);
  }

  if (evidence.target !== expectedTarget) {
    errors.push(`target must match package target ${expectedTarget}`);
  }

  if (evidence.sourceRevision !== expectedSourceRevision) {
    errors.push(`sourceRevision must match package source revision ${expectedSourceRevision}`);
  }

  if (!platform) {
    errors.push(`target ${expectedTarget} does not have a supported signing platform`);
  } else if (evidence.platform !== platform) {
    errors.push(`platform must be ${platform}`);
  }

  if (!Array.isArray(evidence.signedFiles)) {
    errors.push("signedFiles must list the signed release binaries");
  } else {
    const actualSignedFiles = [...evidence.signedFiles].sort();
    if (
      actualSignedFiles.length !== expectedSignedFiles.length ||
      actualSignedFiles.some((file, index) => file !== expectedSignedFiles[index])
    ) {
      errors.push(
        `signedFiles must exactly equal ${expectedSignedFiles.join(", ")}`,
      );
    }
  }

  const codeSigning = evidence.codeSigning;
  if (!codeSigning || typeof codeSigning !== "object" || Array.isArray(codeSigning)) {
    errors.push("codeSigning evidence is required");
  } else {
    if (codeSigning.status !== "signed") {
      errors.push('codeSigning.status must be "signed"');
    }
    if (!isNonEmptyString(codeSigning.identity)) {
      errors.push("codeSigning.identity is required");
    }
    if (
      !isNonEmptyString(codeSigning.certificateSha256) ||
      !/^[0-9a-fA-F]{64}$/.test(codeSigning.certificateSha256)
    ) {
      errors.push("codeSigning.certificateSha256 must be 64 hex characters");
    }
    if (platform === "macos" && !isNonEmptyString(codeSigning.teamId)) {
      errors.push("macOS codeSigning.teamId is required");
    }
    if (platform === "windows" && codeSigning.timestamped !== true) {
      errors.push("Windows codeSigning.timestamped must be true");
    }
  }

  if (platform === "macos") {
    const notarization = evidence.notarization;
    if (
      !notarization ||
      typeof notarization !== "object" ||
      Array.isArray(notarization)
    ) {
      errors.push("macOS notarization evidence is required");
    } else {
      if (notarization.status !== "accepted") {
        errors.push('macOS notarization.status must be "accepted"');
      }
      if (!isNonEmptyString(notarization.requestId)) {
        errors.push("macOS notarization.requestId is required");
      }
      if (notarization.stapled !== true) {
        errors.push("macOS notarization.stapled must be true");
      }
    }
  }
}

if (errors.length > 0) {
  console.error("Signing evidence failed production validation:");
  for (const error of errors) {
    console.error(`- ${error}`);
  }
  process.exit(1);
}
NODE
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

file_mode() {
  local raw_mode
  if raw_mode="$(stat -c '%a' "$1" 2>/dev/null)"; then
    :
  else
    raw_mode="$(stat -f '%Lp' "$1")"
  fi
  printf '%04d' "$raw_mode"
}

file_size() {
  if stat -c '%s' "$1" 2>/dev/null; then
    return
  fi
  stat -f '%z' "$1"
}

validate_stage_file_set() {
  local expected_file="$tmp_root/expected-package-files.txt"
  local actual_file="$tmp_root/actual-package-files.txt"
  printf '%s\n' "${expected_package_files[@]}" | LC_ALL=C sort >"$expected_file"
  (cd "$stage" && find . -type f ! -name "PACKAGE-MANIFEST" -print | sed 's#^\./##' | LC_ALL=C sort) >"$actual_file"
  if ! diff -u "$expected_file" "$actual_file" >/dev/null; then
    echo "Unexpected package file set. Signing hooks may only mutate expected release files." >&2
    diff -u "$expected_file" "$actual_file" >&2 || true
    exit 1
  fi
}

signing_json=""
signing_evidence_path=""
if [[ -n "$sign_command" ]]; then
  signing_evidence_path="$tmp_root/signing-evidence.json"
    CORDAL_SIGNING_STAGE="$stage" \
    CORDAL_SIGNING_VERSION="$version" \
    CORDAL_SIGNING_TARGET="$target" \
    CORDAL_SIGNING_SOURCE_REVISION="$source_revision" \
    CORDAL_SIGNING_EVIDENCE_JSON="$signing_evidence_path" \
    "$sign_command_abs"
  if [[ ! -s "$signing_evidence_path" ]]; then
    echo "Signing command did not write JSON evidence to CORDAL_SIGNING_EVIDENCE_JSON." >&2
    exit 1
  fi
  readme_signing_note="This artifact was externally signed by ${sign_command_name}. Verify the manifest, checksums, and platform-specific signatures before publishing."
else
  signing_json=$(cat <<'JSON'
{
    "mode": "unsigned",
    "allowedBy": "--allow-unsigned"
  }
JSON
)
  readme_signing_note="It is unsigned because it was built with --allow-unsigned. Do not publish it as a production release until platform signing and notarization are complete."
fi

cat >"$stage/README.txt" <<README
Cordal ${version} (${target})

This artifact contains Cordal client binaries, service templates, and install helpers.
${readme_signing_note}
README

validate_stage_file_set

if [[ -n "$sign_command" ]]; then
  validate_signing_evidence "$signing_evidence_path"
  signing_evidence_json="$(json_file_compact "$signing_evidence_path")"
  signing_json=$(cat <<JSON
{
    "mode": "external",
    "command": $(json_string "$sign_command_name"),
    "evidence": $signing_evidence_json
  }
JSON
)
fi

package_manifest_path="$stage/PACKAGE-MANIFEST"
{
  echo "# Cordal package manifest v1"
  echo "product=cordal"
  echo "version=$version"
  echo "target=$target"
  echo "sourceRevision=$source_revision"
  echo "files:"
  while IFS= read -r rel; do
    rel="${rel#./}"
    if [[ "$rel" == *" "* ]]; then
      echo "Package file paths may not contain spaces: $rel" >&2
      exit 1
    fi
    path="$stage/$rel"
    printf '%s %s %s %s\n' "$(sha256_file "$path")" "$(file_mode "$path")" "$(file_size "$path")" "$rel"
  done < <(cd "$stage" && find . -type f ! -name "PACKAGE-MANIFEST" -print | LC_ALL=C sort)
} >"$package_manifest_path"

archive_path="$out_dir_abs/$archive_name"
manifest_path="$out_dir_abs/$manifest_name"
sums_path="$out_dir_abs/SHA256SUMS"

tar -czf "$archive_path" -C "$tmp_root" "$package_name"

archive_sha="$(sha256_file "$archive_path")"
package_manifest_sha="$(sha256_file "$package_manifest_path")"

cat >"$manifest_path" <<JSON
{
  "product": "cordal",
  "version": "$version",
  "target": "$target",
  "sourceRevision": "$source_revision",
  "archive": {
    "name": "$archive_name",
    "sha256": "$archive_sha"
  },
  "packageManifest": {
    "path": "PACKAGE-MANIFEST",
    "sha256": "$package_manifest_sha"
  },
  "binaries": [
    "bin/$cli_binary",
    "bin/$daemon_binary"
  ],
  "serviceTemplates": [
    "install/macos/cordal.plist",
    "install/linux/cordal.service",
    "install/windows/cordal-service.xml"
  ],
  "urlHandlerTemplates": [
    "install/macos/cordal-url-handler.plist",
    "install/linux/cordal-url-handler.desktop",
    "install/windows/cordal-url-handler.reg"
  ],
  "installerScripts": [
    "scripts/install-cordal.sh",
    "scripts/install-cordal.ps1"
  ],
  "signing": $signing_json
}
JSON

{
  echo "$archive_sha  $archive_name"
  echo "$(sha256_file "$manifest_path")  $manifest_name"
} >"$sums_path"

echo "Wrote $archive_path"
echo "Wrote $manifest_path"
echo "Wrote $sums_path"
