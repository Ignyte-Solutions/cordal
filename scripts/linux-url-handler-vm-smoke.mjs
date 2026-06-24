import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";

const repoRoot = new URL("..", import.meta.url);
const vmName = process.env.CORDAL_LINUX_URL_VM_NAME ?? "cordal-e2e";
const sshTarget = process.env.CORDAL_LINUX_URL_VM_SSH ?? `lima-${vmName}`;
const sshConfig =
  process.env.CORDAL_LINUX_URL_VM_SSH_CONFIG ??
  join(homedir(), ".lima", vmName, "ssh.config");
const image =
  process.env.CORDAL_LINUX_URL_VM_BUILD_IMAGE ?? "rust:1.94-bookworm";
const scheme = process.env.CORDAL_LINUX_URL_VM_SCHEME ?? "cordalvmurlsmoke";
const authToken = "linux_vm_url_handler_token_secret";
const version = "0.0.0-linux-url-vm-smoke";
const sourceRevision = "60d424e0000000000000000000000000000000000";
const approvalUrl =
  `${scheme}://approve-join?` +
  new URLSearchParams({
    workspace: "/tmp/cordal-linux-vm-url-smoke/workspace",
    recipient_device_id: "dev_linux_vm_url_smoke",
    key_generation: "1",
  }).toString();

function run(command, args, options = {}) {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: repoRoot,
      env: { ...process.env, LC_ALL: "C", ...options.env },
      stdio: [options.input ? "pipe" : "ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", (error) => {
      resolve({ status: 127, stdout, stderr: `${stderr}${error.message}` });
    });
    child.on("close", (status) => {
      resolve({ status, stdout, stderr });
    });
    if (options.input) {
      child.stdin.end(options.input);
    }
  });
}

function sshArgs(...remoteArgs) {
  const args = [];
  if (sshConfig) {
    args.push("-F", sshConfig);
  }
  args.push(sshTarget, ...remoteArgs);
  return args;
}

function scpArgs(source, target) {
  const args = [];
  if (sshConfig) {
    args.push("-F", sshConfig);
  }
  args.push(source, target);
  return args;
}

function linuxTargetForArch(arch) {
  switch (arch.trim()) {
    case "aarch64":
    case "arm64":
      return {
        dockerPlatform: "linux/arm64",
        rustTarget: "aarch64-unknown-linux-gnu",
      };
    case "x86_64":
    case "amd64":
      return {
        dockerPlatform: "linux/amd64",
        rustTarget: "x86_64-unknown-linux-gnu",
      };
    default:
      throw new Error(`unsupported Linux VM architecture: ${arch}`);
  }
}

const limaVersion = await run("limactl", ["--version"]);
if (limaVersion.status !== 0) {
  console.log(
    "Linux VM URL handler smoke skipped because limactl is unavailable",
  );
  process.exit(0);
}

const dockerVersion = await run("docker", [
  "version",
  "--format",
  "{{.Server.Version}}",
]);
if (dockerVersion.status !== 0) {
  console.log(
    "Linux VM URL handler smoke skipped because Docker is unavailable",
  );
  process.exit(0);
}

const tempRoot = await mkdtemp(join(tmpdir(), "cordal-linux-url-vm-smoke-"));
try {
  const start = await run("limactl", [
    "start",
    "--tty=false",
    "--timeout=5m",
    vmName,
  ]);
  assert.equal(
    start.status,
    0,
    `failed to start Lima VM\nstdout:\n${start.stdout}\nstderr:\n${start.stderr}`,
  );

  const archResult = await run("ssh", sshArgs("uname", "-m"));
  assert.equal(
    archResult.status,
    0,
    `failed to inspect Linux VM architecture\nstdout:\n${archResult.stdout}\nstderr:\n${archResult.stderr}`,
  );
  const target = linuxTargetForArch(archResult.stdout);
  const outDir = join(tempRoot, "out");
  await mkdir(outDir, { recursive: true });

  const buildScript = String.raw`
set -euo pipefail
cd /repo
mkdir -p /out/release
cargo build --bin cordal --bin cordal-daemon >/out/cargo-build.log
bash scripts/package-release.sh \
  --version __VERSION__ \
  --target __TARGET__ \
  --binary-dir target/debug \
  --out-dir /out/release \
  --source-revision __SOURCE_REVISION__ \
  --allow-unsigned >/out/package-release.log
`
    .replace("__VERSION__", version)
    .replace("__TARGET__", target.rustTarget)
    .replace("__SOURCE_REVISION__", sourceRevision);

  const build = await run("docker", [
    "run",
    "--rm",
    "--platform",
    target.dockerPlatform,
    "-v",
    `${repoRoot.pathname}:/repo`,
    "-v",
    `${outDir}:/out`,
    image,
    "bash",
    "-c",
    buildScript,
  ]);
  if (build.status !== 0) {
    for (const fileName of ["cargo-build.log", "package-release.log"]) {
      try {
        const contents = await readFile(join(outDir, fileName), "utf8");
        console.error(`--- ${fileName} ---\n${contents}`);
      } catch {
        console.error(`--- ${fileName} missing ---`);
      }
    }
  }
  assert.equal(
    build.status,
    0,
    `failed to build Linux URL handler package\nstdout:\n${build.stdout}\nstderr:\n${build.stderr}`,
  );

  const archive = join(
    outDir,
    "release",
    `cordal-${version}-${target.rustTarget}.tar.gz`,
  );
  const remoteArchive = "/tmp/cordal-linux-url-vm-smoke.tar.gz";
  const upload = await run(
    "scp",
    scpArgs(archive, `${sshTarget}:${remoteArchive}`),
  );
  assert.equal(
    upload.status,
    0,
    `failed to copy Linux URL handler package into VM\nstdout:\n${upload.stdout}\nstderr:\n${upload.stderr}`,
  );

  const remoteScript = String.raw`
set -euo pipefail
root="/tmp/cordal-linux-vm-url-smoke"
archive="/tmp/cordal-linux-url-vm-smoke.tar.gz"
extract_dir="$root/extract"
home_dir="$root/home"
prefix="$root/install root"
scheme="__SCHEME__"
approval_url="__APPROVAL_URL__"
auth_token="__AUTH_TOKEN__"

cleanup() {
  rm -rf "$root"
  rm -f "$archive"
}
trap cleanup EXIT

rm -rf "$root"
mkdir -p "$extract_dir" "$home_dir" "$prefix"
tar -xzf "$archive" -C "$extract_dir"
pkg="$(find "$extract_dir" -mindepth 1 -maxdepth 1 -type d | head -n 1)"
test -n "$pkg"

if ! command -v xdg-mime >/dev/null 2>&1 || ! command -v gio >/dev/null 2>&1; then
  sudo DEBIAN_FRONTEND=noninteractive apt-get update > "$root/apt-update.log"
  sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends xdg-utils libglib2.0-bin > "$root/apt-install.log"
fi

export HOME="$home_dir"
export XDG_CONFIG_HOME="$home_dir/.config"
export XDG_DATA_HOME="$home_dir/.local/share"
export CORDAL_URL_HANDLER_SCHEME="$scheme"

installer_output="$(bash "$pkg/scripts/install-cordal.sh" \
  --package-root "$pkg" \
  --prefix "$prefix" \
  --register-url-handler \
  --auth-token "$auth_token" 2>&1)"
printf "%s\n" "$installer_output" > "$root/installer-output.txt"
case "$installer_output" in
  *"$auth_token"*)
    echo "installer leaked URL handler auth token" >&2
    exit 40
    ;;
esac

"$prefix/bin/cordal" --help > "$root/cordal-help.txt"
mv "$prefix/bin/cordal" "$prefix/bin/cordal.real"
cat > "$prefix/bin/cordal" <<STUB
#!/bin/sh
set -eu
printf "%s\n" "\$@" > "$root/cordal-args.txt"
printenv CORDAL_AUTH_TOKEN > "$root/cordal-auth-env.txt"
STUB
chmod 0755 "$prefix/bin/cordal"

desktop="$XDG_DATA_HOME/applications/cordal-url-handler.desktop"
mimeapps="$XDG_CONFIG_HOME/mimeapps.list"
cp "$desktop" "$root/cordal-url-handler.desktop"
cp "$mimeapps" "$root/mimeapps.list"
xdg-mime query default "x-scheme-handler/$scheme" > "$root/xdg-default.txt"
grep -F "MimeType=x-scheme-handler/$scheme;" "$desktop"
grep -F "Exec=\"$prefix/bin/cordal-url-handler\" %u" "$desktop"
grep -F "x-scheme-handler/$scheme=cordal-url-handler.desktop" "$mimeapps"
grep -F "$auth_token" "$desktop" && exit 41
grep -F "$auth_token" "$mimeapps" && exit 42

gio open "$approval_url" > "$root/gio-open-out.txt" 2> "$root/gio-open-err.txt"
i=0
while [ ! -f "$root/cordal-args.txt" ] && [ "$i" -lt 50 ]; do
  sleep 0.1
  i=$((i + 1))
done
test -f "$root/cordal-args.txt"
cp "$root/cordal-args.txt" "$root/cordal-args-allowed.txt"
rm "$root/cordal-args.txt"

assert_blocked_dispatch() {
  url="$1"
  name="$2"
  rm -f "$root/cordal-args.txt"
  set +e
  gio open "$url" > "$root/$name-out.txt" 2> "$root/$name-err.txt"
  status="$?"
  set -e
  printf "%s\n" "$status" > "$root/$name-status.txt"
  sleep 1
  test ! -e "$root/cordal-args.txt"
}

assert_blocked_dispatch "$scheme://approve-join?auth_token=leaked&recipient_device_id=dev_linux_vm_url_smoke" "blocked"
assert_blocked_dispatch "$scheme://approve-join?auth%5Ftoken=leaked&recipient_device_id=dev_linux_vm_url_smoke" "blocked-encoded"

combined="$(cat "$root/installer-output.txt" "$root/cordal-help.txt" "$root/gio-open-out.txt" "$root/gio-open-err.txt" "$root/cordal-url-handler.desktop" "$root/mimeapps.list")"
case "$combined" in
  *"$auth_token"*)
    echo "URL handler VM smoke output leaked auth token" >&2
    exit 43
    ;;
esac

echo "linux vm url handler default: $(cat "$root/xdg-default.txt")"
echo "linux vm url handler args: $(head -n 2 "$root/cordal-args-allowed.txt" | tr '\n' ' ')"
echo "linux vm url handler dispatch: gio open"
`
    .replace("__SCHEME__", scheme)
    .replace("__APPROVAL_URL__", approvalUrl)
    .replace("__AUTH_TOKEN__", authToken);

  const smoke = await run("ssh", sshArgs("bash", "-s"), {
    input: remoteScript,
  });
  if (smoke.status !== 0) {
    console.error(`Linux VM URL handler smoke failed stdout:\n${smoke.stdout}`);
    console.error(`Linux VM URL handler smoke failed stderr:\n${smoke.stderr}`);
  }
  assert.equal(smoke.status, 0, "Linux VM URL handler smoke failed");
  assert.doesNotMatch(smoke.stdout, new RegExp(authToken));
  assert.doesNotMatch(smoke.stderr, new RegExp(authToken));
  assert.match(
    smoke.stdout,
    /linux vm url handler default: cordal-url-handler\.desktop/,
  );
  assert.match(
    smoke.stdout,
    /linux vm url handler args: security approve-join-link /,
  );
  assert.match(smoke.stdout, /linux vm url handler dispatch: gio open/);

  console.log("Linux VM cordal:// URL handler dispatch smoke passed");
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
