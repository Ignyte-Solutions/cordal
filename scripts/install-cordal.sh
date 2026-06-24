#!/usr/bin/env bash
set -euo pipefail

prefix="/usr/local"
package_root=""
install_service="false"
register_url_handler="false"
workspace=""
state_dir=""
api_base_url=""
auth_token=""
dry_run="false"
url_handler_scheme="${CORDAL_URL_HANDLER_SCHEME:-cordal}"
url_handler_app_name="${CORDAL_URL_HANDLER_APP_NAME:-Cordal URL Handler}"
url_handler_bundle_id="${CORDAL_URL_HANDLER_BUNDLE_ID:-com.cordal.url-handler}"

usage() {
  cat >&2 <<'USAGE'
Usage: install-cordal.sh [options]

Options:
  --prefix <dir>          Install prefix. Defaults to /usr/local.
  --package-root <dir>    Extracted package root. Defaults to parent of this script.
  --install-service       Run cordal install-service after copying binaries.
  --register-url-handler  Register cordal:// approval links for this user.
  --workspace <dir>       Absolute workspace path for service install.
  --state-dir <dir>       Absolute state directory for service install.
  --api-base-url <url>    API base URL passed to the installed service.
  --auth-token <token>    Auth token passed to the installed service.
  --dry-run               Print actions without copying or installing.
  -h, --help              Show this help.
USAGE
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)
      prefix="${2:-}"
      shift 2
      ;;
    --package-root)
      package_root="${2:-}"
      shift 2
      ;;
    --install-service)
      install_service="true"
      shift
      ;;
    --register-url-handler)
      register_url_handler="true"
      shift
      ;;
    --workspace)
      workspace="${2:-}"
      shift 2
      ;;
    --state-dir)
      state_dir="${2:-}"
      shift 2
      ;;
    --api-base-url)
      api_base_url="${2:-}"
      shift 2
      ;;
    --auth-token)
      auth_token="${2:-}"
      shift 2
      ;;
    --dry-run)
      dry_run="true"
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

if [[ -z "$package_root" ]]; then
  package_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
else
  package_root="$(cd "$package_root" && pwd)"
fi

package_manifest_error() {
  echo "$1" >&2
  exit 1
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

package_file_mode() {
  local raw_mode
  if raw_mode="$(stat -c '%a' "$1" 2>/dev/null)"; then
    :
  else
    raw_mode="$(stat -f '%Lp' "$1")"
  fi
  printf '%04d' "$raw_mode"
}

package_file_size() {
  if stat -c '%s' "$1" 2>/dev/null; then
    return
  fi
  stat -f '%z' "$1"
}

validate_package_manifest_path() {
  local rel="$1"
  if [[ -z "$rel" || "$rel" == /* || "$rel" == *"\\"* || "$rel" == *":"* || "$rel" == *" "* ]]; then
    package_manifest_error "Invalid package manifest path: $rel"
  fi
  case "/$rel" in
    *"/../"* | *"/..")
      package_manifest_error "Invalid package manifest path: $rel"
      ;;
  esac
}

verify_package_manifest() {
  local manifest="$package_root/PACKAGE-MANIFEST"
  if [[ ! -f "$manifest" ]]; then
    package_manifest_error "Package manifest missing: $manifest"
  fi

  local files_section="false"
  local seen_files=0
  local line
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    if [[ "$line" == "files:" ]]; then
      files_section="true"
      continue
    fi
    [[ "$files_section" == "true" ]] || continue

    local expected_sha expected_mode expected_size rel extra
    read -r expected_sha expected_mode expected_size rel extra <<<"$line"
    if [[ -z "$expected_sha" || -z "$expected_mode" || -z "$expected_size" || -z "$rel" || -n "${extra:-}" ]]; then
      package_manifest_error "Malformed package manifest file entry: $line"
    fi
    if [[ ! "$expected_sha" =~ ^[0-9a-f]{64}$ ]]; then
      package_manifest_error "Malformed package manifest hash for $rel"
    fi
    if [[ ! "$expected_mode" =~ ^[0-9]{4}$ ]]; then
      package_manifest_error "Malformed package manifest mode for $rel"
    fi
    if [[ ! "$expected_size" =~ ^[0-9]+$ ]]; then
      package_manifest_error "Malformed package manifest size for $rel"
    fi

    validate_package_manifest_path "$rel"
    local path="$package_root/$rel"
    if [[ ! -f "$path" ]]; then
      package_manifest_error "Package manifest file missing: $rel"
    fi

    local actual_size actual_mode actual_sha
    actual_size="$(package_file_size "$path")"
    if [[ "$actual_size" != "$expected_size" ]]; then
      package_manifest_error "Package manifest size mismatch for $rel"
    fi
    actual_mode="$(package_file_mode "$path")"
    if [[ "$actual_mode" != "$expected_mode" ]]; then
      package_manifest_error "Package manifest mode mismatch for $rel"
    fi
    actual_sha="$(sha256_file "$path")"
    if [[ "$actual_sha" != "$expected_sha" ]]; then
      package_manifest_error "Package manifest hash mismatch for $rel"
    fi
    seen_files=$((seen_files + 1))
  done <"$manifest"

  if [[ "$seen_files" -eq 0 ]]; then
    package_manifest_error "Package manifest contains no files"
  fi
}

verify_package_manifest

if [[ "$install_service" == "true" && ( -z "$workspace" || -z "$state_dir" ) ]]; then
  echo "--install-service requires --workspace and --state-dir" >&2
  exit 2
fi

shell_single_quote() {
  printf "'%s'" "$(printf "%s" "$1" | sed "s/'/'\\\\''/g")"
}

write_confirmed_secure_store_fallback_env() {
  local path="${CORDAL_SECURE_STORE_FALLBACK_PATH:-}"
  local key_hex="${CORDAL_SECURE_STORE_FALLBACK_KEY_HEX:-}"
  local confirm="${CORDAL_SECURE_STORE_FALLBACK_CONFIRM:-}"
  if [[ -z "$path" && -z "$key_hex" && -z "$confirm" ]]; then
    return
  fi
  if [[ -z "$path" || -z "$key_hex" || "$confirm" != "1" ]]; then
    echo "CORDAL_SECURE_STORE_FALLBACK_PATH, CORDAL_SECURE_STORE_FALLBACK_KEY_HEX, and CORDAL_SECURE_STORE_FALLBACK_CONFIRM=1 are required together" >&2
    exit 2
  fi
  if [[ ! "$key_hex" =~ ^[0-9A-Fa-f]{64}$ ]]; then
    echo "CORDAL_SECURE_STORE_FALLBACK_KEY_HEX must be 32 bytes of hex" >&2
    exit 2
  fi
  printf "CORDAL_SECURE_STORE_FALLBACK_PATH="
  shell_single_quote "$path"
  printf "\nCORDAL_SECURE_STORE_FALLBACK_KEY_HEX="
  shell_single_quote "$key_hex"
  printf "\nCORDAL_SECURE_STORE_FALLBACK_CONFIRM='1'\n"
}

validate_url_handler_settings() {
  if [[ ! "$url_handler_scheme" =~ ^[A-Za-z][A-Za-z0-9.+-]*$ ]]; then
    echo "CORDAL_URL_HANDLER_SCHEME must be a valid URL scheme" >&2
    exit 2
  fi
  if [[ -z "$url_handler_app_name" || "$url_handler_app_name" == *"/"* ]]; then
    echo "CORDAL_URL_HANDLER_APP_NAME must be a non-empty app name without slashes" >&2
    exit 2
  fi
  if [[ ! "$url_handler_bundle_id" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$ || "$url_handler_bundle_id" == *".."* ]]; then
    echo "CORDAL_URL_HANDLER_BUNDLE_ID must be a valid bundle identifier" >&2
    exit 2
  fi
}

applescript_string() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf "%s" "$value"
}

javascript_string() {
  printf "%s" "$1"
}

desktop_exec_quote() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  value="${value//\$/\\\$}"
  value="${value//\`/\\\`}"
  printf '"%s"' "$value"
}

sed_replacement_escape() {
  printf "%s" "$1" | sed -e 's/[#&\]/\\&/g'
}

plist_set_or_add_string() {
  local plist="$1"
  local key="$2"
  local value="$3"
  /usr/libexec/PlistBuddy -c "Set :$key $value" "$plist" >/dev/null 2>&1 ||
    /usr/libexec/PlistBuddy -c "Add :$key string $value" "$plist" >/dev/null
}

set_macos_default_url_handler() {
  local escaped_scheme
  local escaped_bundle_id
  escaped_scheme="$(javascript_string "$url_handler_scheme")"
  escaped_bundle_id="$(javascript_string "$url_handler_bundle_id")"
  osascript -l JavaScript <<JXA
ObjC.import('Foundation')
ObjC.import('CoreServices')
const scheme = $.NSString.alloc.initWithUTF8String('$escaped_scheme')
const bundle = $.NSString.alloc.initWithUTF8String('$escaped_bundle_id')
const result = $.LSSetDefaultHandlerForURLScheme(scheme, bundle)
if (result !== 0) {
  throw new Error('LSSetDefaultHandlerForURLScheme failed with status ' + result)
}
JXA
}

write_url_handler_env() {
  local env_dir="${XDG_CONFIG_HOME:-$HOME/.config}/cordal"
  local env_file="$env_dir/url-handler.env"
  mkdir -p "$env_dir"
  umask 077
  {
    echo "# Cordal local URL handler environment"
    if [[ -n "$auth_token" ]]; then
      printf "CORDAL_AUTH_TOKEN="
      shell_single_quote "$auth_token"
      printf "\n"
    fi
    write_confirmed_secure_store_fallback_env
  } >"$env_file"
  chmod 0600 "$env_file"
  printf "%s" "$env_file"
}

write_url_handler_wrapper() {
  local wrapper_path="$1"
  local env_file="$2"
  mkdir -p "$(dirname "$wrapper_path")"
  cat >"$wrapper_path" <<WRAPPER
#!/usr/bin/env sh
set -eu
env_file="\${CORDAL_URL_HANDLER_ENV:-$env_file}"
if [ -f "\$env_file" ]; then
  set -a
  . "\$env_file"
  set +a
fi
if [ "\$#" -lt 1 ]; then
  echo "cordal-url-handler requires an approval URL" >&2
  exit 2
fi
approval_url="\$1"
if command -v perl >/dev/null 2>&1; then
  decoded_approval_url="\$(printf '%s' "\$approval_url" | perl -pe 's/%([0-9A-Fa-f]{2})/chr(hex(\$1))/eg')"
else
  decoded_approval_url="\$approval_url"
fi
lower_approval_url="\$(printf '%s' "\$decoded_approval_url" | tr '[:upper:]' '[:lower:]')"
case "\$lower_approval_url" in
  *"auth_token="*|*"auth-token="*|*"?token="*|*"&token="*|*";token="*|*"access_token="*|*"access-token="*|*"refresh_token="*|*"refresh-token="*|*"content_key="*|*"content-key="*|*"private_key="*|*"private-key="*|*"raw_key="*|*"raw-key="*|*"recovery""_phrase="*|*"recovery-phrase="*|*"secret="*|*"envelope_ciphertext="*|*"envelope-ciphertext="*)
    echo "approval URL must not contain auth tokens or key material" >&2
    exit 2
    ;;
esac
exec "$install_bin_dir/cordal" security approve-join-link "\$approval_url"
WRAPPER
  chmod 0755 "$wrapper_path"
}

register_url_handler_for_platform() {
  validate_url_handler_settings
  local wrapper_path="$install_bin_dir/cordal-url-handler"

  if [[ "$dry_run" == "true" ]]; then
    echo "Would write Cordal URL handler wrapper at $wrapper_path"
    if [[ -n "$auth_token" ]]; then
      echo "Would write local URL handler auth environment"
    fi
    if [[ -n "${CORDAL_SECURE_STORE_FALLBACK_PATH:-}${CORDAL_SECURE_STORE_FALLBACK_KEY_HEX:-}${CORDAL_SECURE_STORE_FALLBACK_CONFIRM:-}" ]]; then
      echo "Would write confirmed local URL handler secure-store fallback environment"
    fi
    echo "Would register $url_handler_scheme:// URL handler for this user"
    return
  fi

  local env_file
  env_file="$(write_url_handler_env)"
  write_url_handler_wrapper "$wrapper_path" "$env_file"

  case "$(uname -s)" in
    Darwin)
      local app_dir="$HOME/Applications/$url_handler_app_name.app"
      local script_dir
      script_dir="$(mktemp -d)"
      local escaped_wrapper
      escaped_wrapper="$(applescript_string "$wrapper_path")"
      cat >"$script_dir/main.applescript" <<APPLESCRIPT
on open location this_URL
  do shell script quoted form of "$escaped_wrapper" & " " & quoted form of this_URL
end open location
APPLESCRIPT
      mkdir -p "$(dirname "$app_dir")"
      rm -rf "$app_dir"
      osacompile -o "$app_dir" "$script_dir/main.applescript"
      rm -rf "$script_dir"
      local plist="$app_dir/Contents/Info.plist"
      plist_set_or_add_string "$plist" "CFBundleIdentifier" "$url_handler_bundle_id"
      plist_set_or_add_string "$plist" "CFBundleName" "$url_handler_app_name"
      /usr/libexec/PlistBuddy -c "Delete :CFBundleURLTypes" "$plist" >/dev/null 2>&1 || true
      /usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes array" "$plist" >/dev/null
      /usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0 dict" "$plist" >/dev/null
      /usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLName string Cordal Approval Links" "$plist" >/dev/null
      /usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes array" "$plist" >/dev/null
      /usr/libexec/PlistBuddy -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string $url_handler_scheme" "$plist" >/dev/null
      if [[ "${CORDAL_SKIP_URL_HANDLER_REGISTER:-}" != "1" ]]; then
        local lsregister="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
        if [[ -x "$lsregister" ]]; then
          "$lsregister" -f "$app_dir"
        fi
        set_macos_default_url_handler
      fi
      ;;
    Linux)
      local desktop_dir="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
      local desktop_file="$desktop_dir/cordal-url-handler.desktop"
      local desktop_exec
      local escaped_desktop_exec
      local escaped_scheme
      desktop_exec="$(desktop_exec_quote "$wrapper_path")"
      escaped_desktop_exec="$(sed_replacement_escape "$desktop_exec")"
      escaped_scheme="$(sed_replacement_escape "$url_handler_scheme")"
      mkdir -p "$desktop_dir"
      sed \
        -e "s#__CORDAL_URL_HANDLER__#$escaped_desktop_exec#g" \
        -e "s#__CORDAL_SCHEME__#$escaped_scheme#g" \
        "$package_root/install/linux/cordal-url-handler.desktop" >"$desktop_file"
      chmod 0644 "$desktop_file"
      if [[ "${CORDAL_SKIP_URL_HANDLER_REGISTER:-}" != "1" ]] && command -v xdg-mime >/dev/null 2>&1; then
        xdg-mime default cordal-url-handler.desktop "x-scheme-handler/$url_handler_scheme"
      fi
      ;;
    *)
      echo "cordal:// URL handler registration is supported by this script on macOS and Linux only" >&2
      exit 2
      ;;
  esac

  echo "Cordal $url_handler_scheme:// URL handler registered for this user"
}

install_bin_dir="$prefix/bin"
actions=(
  "install -m 0755 $package_root/bin/cordal $install_bin_dir/cordal"
  "install -m 0755 $package_root/bin/cordal-daemon $install_bin_dir/cordal-daemon"
)

if [[ "$dry_run" == "true" ]]; then
  echo "Would create $install_bin_dir"
  printf 'Would run: %s\n' "${actions[@]}"
else
  mkdir -p "$install_bin_dir"
  install -m 0755 "$package_root/bin/cordal" "$install_bin_dir/cordal"
  install -m 0755 "$package_root/bin/cordal-daemon" "$install_bin_dir/cordal-daemon"
fi

if [[ "$install_service" == "true" ]]; then
  service_cmd=("$install_bin_dir/cordal" "install-service" "--workspace" "$workspace" "--state-dir" "$state_dir")
  if [[ -n "$api_base_url" ]]; then
    service_cmd+=("--api-base-url" "$api_base_url")
  fi
  if [[ "$dry_run" == "true" ]]; then
    printf 'Would run:'
    if [[ -n "$auth_token" ]]; then
      printf ' CORDAL_AUTH_TOKEN=%q' "[redacted]"
    fi
    printf ' %q' "${service_cmd[@]}"
    printf '\n'
  else
    if [[ -n "$auth_token" ]]; then
      CORDAL_AUTH_TOKEN="$auth_token" "${service_cmd[@]}"
    else
      "${service_cmd[@]}"
    fi
  fi
fi

if [[ "$register_url_handler" == "true" ]]; then
  register_url_handler_for_platform
fi

echo "Cordal binaries installed under $install_bin_dir"
