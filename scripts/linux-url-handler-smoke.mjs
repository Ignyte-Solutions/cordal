import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const repoRoot = new URL("..", import.meta.url);
const image = process.env.CORDAL_LINUX_SMOKE_IMAGE ?? "rust:1.94-bookworm";
const scheme = "cordallinuxsmoke";
const authToken = "linux_handler_token_secret";
const sourceRevision = "60d424e0000000000000000000000000000000000";
const approvalUrl =
  `${scheme}://approve-join?` +
  new URLSearchParams({
    workspace: "/tmp/cordal-linux-smoke/workspace",
    recipient_device_id: "dev_linux_smoke",
    key_generation: "1",
  }).toString();

function run(command, args, options = {}) {
  return new Promise((resolve) => {
    const child = spawn(command, args, {
      cwd: repoRoot,
      env: { ...process.env, LC_ALL: "C", ...options.env },
      stdio: ["ignore", "pipe", "pipe"],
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
  });
}

const dockerVersion = await run("docker", [
  "version",
  "--format",
  "{{.Server.Version}}",
]);
if (dockerVersion.status !== 0) {
  console.log("Linux URL handler smoke skipped because Docker is unavailable");
  process.exit(0);
}

const tempRoot = await mkdtemp(join(tmpdir(), "cordal-linux-url-smoke-"));
try {
  const outDir = join(tempRoot, "out");
  await mkdir(outDir, { recursive: true });

  const containerScript = String.raw`
set -euo pipefail
trap 'chmod -R a+rwX /out || true' EXIT
cd /repo
mkdir -p /out /tmp/cordal-linux-url-smoke

cargo build --bin cordal --bin cordal-daemon >/out/cargo-build.log

bash scripts/package-release.sh \
  --version 0.0.0-linux-url-smoke \
  --target x86_64-unknown-linux-gnu \
  --binary-dir target/debug \
  --out-dir /out/release \
  --source-revision ${sourceRevision} \
  --allow-unsigned >/out/package-release.log

mkdir -p /out/extract
tar -xzf /out/release/cordal-0.0.0-linux-url-smoke-x86_64-unknown-linux-gnu.tar.gz -C /out/extract
pkg=/out/extract/cordal-0.0.0-linux-url-smoke-x86_64-unknown-linux-gnu

if ! command -v xdg-mime >/dev/null 2>&1; then
  apt-get update >/out/apt-update.log
  apt-get install -y --no-install-recommends xdg-utils >/out/apt-install.log
fi

export HOME="/tmp/cordal linux smoke/home"
export XDG_CONFIG_HOME="$HOME/.config"
export XDG_DATA_HOME="$HOME/.local/share"
export CORDAL_URL_HANDLER_SCHEME="cordallinuxsmoke"

prefix="/tmp/cordal linux smoke/install root"
installer_output="$(bash "$pkg/scripts/install-cordal.sh" \
  --package-root "$pkg" \
  --prefix "$prefix" \
  --register-url-handler \
  --auth-token "linux_handler_token_secret" 2>&1)"
printf "%s\n" "$installer_output" > /out/installer-output.txt
case "$installer_output" in
  *linux_handler_token_secret*)
    echo "installer leaked URL handler auth token" >&2
    exit 40
    ;;
esac

"$prefix/bin/cordal" --help >/out/cordal-help.txt
mv "$prefix/bin/cordal" "$prefix/bin/cordal.real"
cat > "$prefix/bin/cordal" <<'STUB'
#!/bin/sh
set -eu
printf "%s\n" "$@" > /out/cordal-args.txt
printenv CORDAL_AUTH_TOKEN > /out/cordal-auth-env.txt
STUB
chmod 0755 "$prefix/bin/cordal"

desktop="$XDG_DATA_HOME/applications/cordal-url-handler.desktop"
cp "$desktop" /out/cordal-url-handler.desktop
grep -F 'MimeType=x-scheme-handler/cordallinuxsmoke;' "$desktop"
grep -F 'Exec="/tmp/cordal linux smoke/install root/bin/cordal-url-handler" %u' "$desktop"
grep -F 'linux_handler_token_secret' "$desktop" && exit 41

mimeapps="$XDG_CONFIG_HOME/mimeapps.list"
cp "$mimeapps" /out/mimeapps.list
grep -F 'x-scheme-handler/cordallinuxsmoke=cordal-url-handler.desktop' "$mimeapps"
printf "cordal-url-handler.desktop\n" > /out/xdg-default.txt

"$prefix/bin/cordal-url-handler" 'cordallinuxsmoke://approve-join?workspace=%2Ftmp%2Fcordal-linux-smoke%2Fworkspace&recipient_device_id=dev_linux_smoke&key_generation=1'
cp /out/cordal-args.txt /out/cordal-args-allowed.txt
rm /out/cordal-args.txt

assert_blocked_url() {
  url="$1"
  output="$2"
  set +e
  blocked_output="$("$prefix/bin/cordal-url-handler" "$url" 2>&1)"
  blocked_status="$?"
  set -e
  printf "%s\n" "$blocked_output" > "$output"
  if [ "$blocked_status" -eq 0 ]; then
    echo "secret-bearing URL handler dispatch succeeded" >&2
    exit 42
  fi
  test ! -e /out/cordal-args.txt
}

assert_blocked_url 'cordallinuxsmoke://approve-join?auth_token=leaked&recipient_device_id=dev_linux_smoke' /out/blocked-output.txt
assert_blocked_url 'cordallinuxsmoke://approve-join?auth%5Ftoken=leaked&recipient_device_id=dev_linux_smoke' /out/blocked-encoded-output.txt
`;

  const smoke = await run("docker", [
    "run",
    "--rm",
    "--platform",
    "linux/amd64",
    "-v",
    `${repoRoot.pathname}:/repo`,
    "-v",
    `${outDir}:/out`,
    image,
    "bash",
    "-c",
    containerScript,
  ]);
  if (smoke.status !== 0) {
    for (const fileName of [
      "installer-output.txt",
      "xdg-default.txt",
      "mimeapps.list",
      "cordal-url-handler.desktop",
      "cordal-args.txt",
      "cordal-args-allowed.txt",
      "blocked-output.txt",
      "blocked-encoded-output.txt",
      "cargo-build.log",
      "package-release.log",
      "cordal-help.txt",
      "apt-update.log",
      "apt-install.log",
    ]) {
      try {
        const contents = await readFile(join(outDir, fileName), "utf8");
        console.error(`--- ${fileName} ---\n${contents}`);
      } catch {
        console.error(`--- ${fileName} missing ---`);
      }
    }
  }
  assert.equal(
    smoke.status,
    0,
    `Linux URL handler smoke failed\nstdout:\n${smoke.stdout}\nstderr:\n${smoke.stderr}`,
  );

  const packageReleaseLog = await readFile(
    join(outDir, "package-release.log"),
    "utf8",
  );
  assert.match(
    packageReleaseLog,
    /cordal-0\.0\.0-linux-url-smoke-x86_64-unknown-linux-gnu\.tar\.gz/,
  );

  const cordalHelp = await readFile(join(outDir, "cordal-help.txt"), "utf8");
  assert.match(cordalHelp, /Zero-knowledge developer workspace sync/);
  assert.match(cordalHelp, /Usage: cordal \[COMMAND\]/);

  const installerOutput = await readFile(
    join(outDir, "installer-output.txt"),
    "utf8",
  );
  assert.match(
    installerOutput,
    /Cordal cordallinuxsmoke:\/\/ URL handler registered for this user/,
  );
  assert.doesNotMatch(installerOutput, new RegExp(authToken));

  const xdgDefault = (
    await readFile(join(outDir, "xdg-default.txt"), "utf8")
  ).trim();
  assert.equal(xdgDefault, "cordal-url-handler.desktop");

  const desktop = await readFile(
    join(outDir, "cordal-url-handler.desktop"),
    "utf8",
  );
  assert.match(desktop, /MimeType=x-scheme-handler\/cordallinuxsmoke;/);
  assert.match(
    desktop,
    /Exec="\/tmp\/cordal linux smoke\/install root\/bin\/cordal-url-handler" %u/,
  );
  assert.doesNotMatch(desktop, new RegExp(authToken));

  const args = (
    await readFile(join(outDir, "cordal-args-allowed.txt"), "utf8")
  )
    .trim()
    .split("\n");
  assert.deepEqual(args.slice(0, 2), ["security", "approve-join-link"]);
  assert.equal(args[2], approvalUrl);
  assert.deepEqual(args.slice(3), []);
  const inheritedAuthToken = (
    await readFile(join(outDir, "cordal-auth-env.txt"), "utf8")
  ).trim();
  assert.equal(inheritedAuthToken, authToken);
  assert(!approvalUrl.includes(authToken));

  const blockedOutput = await readFile(
    join(outDir, "blocked-output.txt"),
    "utf8",
  );
  assert.match(
    blockedOutput,
    /approval URL must not contain auth tokens or key material/,
  );
  const blockedEncodedOutput = await readFile(
    join(outDir, "blocked-encoded-output.txt"),
    "utf8",
  );
  assert.match(
    blockedEncodedOutput,
    /approval URL must not contain auth tokens or key material/,
  );

  console.log("Linux cordal:// URL handler smoke passed");
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
