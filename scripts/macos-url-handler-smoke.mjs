import { spawn } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const repoRoot = new URL("..", import.meta.url);
const sourceRevision = "60d424e0000000000000000000000000000000000";

function shellSingleQuote(value) {
  return `'${value.replaceAll("'", `'\\''`)}'`;
}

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
    child.on("close", (status) => {
      resolve({ status, stdout, stderr });
    });
  });
}

async function waitForDispatch(logPath, expectedUrl) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    try {
      const log = await readFile(logPath, "utf8");
      if (log.includes("ARG[0]=security") && log.includes(expectedUrl)) {
        return log;
      }
    } catch (error) {
      if (error.code !== "ENOENT") {
        throw error;
      }
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`Cordal URL handler did not dispatch ${expectedUrl}`);
}

async function assertRejectsSecretUrl(handlerPath, url, logPath) {
  await rm(logPath, { force: true });
  const rejected = await run(handlerPath, [url]);
  if (rejected.status === 0) {
    throw new Error(`secret-bearing URL handler dispatch succeeded for ${url}`);
  }
  if (
    !rejected.stderr.includes(
      "approval URL must not contain auth tokens or key material",
    )
  ) {
    throw new Error(
      `secret-bearing URL rejection was unexpected\n${rejected.stderr}`,
    );
  }
  try {
    const blockedLog = await readFile(logPath, "utf8");
    throw new Error(
      `secret-bearing URL invoked cordal recorder unexpectedly\n${blockedLog}`,
    );
  } catch (error) {
    if (error.code !== "ENOENT") {
      throw error;
    }
  }
}

if (process.platform !== "darwin") {
  console.log("macOS URL handler smoke skipped on non-macOS host");
  process.exit(0);
}

const tempRoot = await mkdtemp(join(tmpdir(), "cordal-url-handler-smoke-"));
const hostTarget =
  process.arch === "arm64" ? "aarch64-apple-darwin" : "x86_64-apple-darwin";
const packageName = `cordal-0.0.0-macos-url-smoke-${hostTarget}`;
const releaseDir = join(tempRoot, "release");
const extractRoot = join(tempRoot, "extract");
const packageRoot = join(extractRoot, packageName);
const prefix = join(tempRoot, "install");
const configHome = join(tempRoot, "config");
const logPath = join(tempRoot, "handler-args.log");
const scheme = `cordalsmoke${process.pid}`;
const appName = `Cordal URL Handler Smoke ${process.pid}`;
const bundleId = `com.cordal.urlhandlersmoke.${process.pid}`;
const appDir = join(process.env.HOME ?? "", "Applications", `${appName}.app`);
const approvalUrl =
  `${scheme}://approve-join?` +
  "workspace_id=wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&" +
  "scope_id=scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&" +
  "recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&" +
  "key_generation=1&verification_code=ABCD";

try {
  await mkdir(configHome, { recursive: true });

  const build = await run("cargo", [
    "build",
    "--bin",
    "cordal",
    "--bin",
    "cordal-daemon",
  ]);
  await writeFile(
    join(tempRoot, "cargo-build.log"),
    `${build.stdout}${build.stderr}`,
  );
  if (build.status !== 0) {
    throw new Error(`cargo build failed\n${build.stdout}\n${build.stderr}`);
  }

  const packaged = await run("bash", [
    "scripts/package-release.sh",
    "--version",
    "0.0.0-macos-url-smoke",
    "--target",
    hostTarget,
    "--binary-dir",
    "target/debug",
    "--out-dir",
    releaseDir,
    "--source-revision",
    sourceRevision,
    "--allow-unsigned",
  ]);
  await writeFile(
    join(tempRoot, "package-release.log"),
    `${packaged.stdout}${packaged.stderr}`,
  );
  if (packaged.status !== 0) {
    throw new Error(
      `package-release.sh failed\n${packaged.stdout}\n${packaged.stderr}`,
    );
  }

  await mkdir(extractRoot, { recursive: true });
  const extract = await run("tar", [
    "-xzf",
    join(releaseDir, `${packageName}.tar.gz`),
    "-C",
    extractRoot,
  ]);
  if (extract.status !== 0) {
    throw new Error(`tar extract failed\n${extract.stdout}\n${extract.stderr}`);
  }

  const install = await run(
    "bash",
    [
      "scripts/install-cordal.sh",
      "--package-root",
      packageRoot,
      "--prefix",
      prefix,
      "--register-url-handler",
      "--auth-token",
      "mock_user_url_handler_smoke",
    ],
    {
      env: {
        XDG_CONFIG_HOME: configHome,
        CORDAL_URL_HANDLER_SCHEME: scheme,
        CORDAL_URL_HANDLER_APP_NAME: appName,
        CORDAL_URL_HANDLER_BUNDLE_ID: bundleId,
      },
    },
  );
  if (install.status !== 0) {
    throw new Error(
      `install-cordal.sh failed\n${install.stdout}\n${install.stderr}`,
    );
  }
  if (install.stdout.includes("mock_user_url_handler_smoke")) {
    throw new Error("installer printed URL handler auth token");
  }

  const help = await run(join(prefix, "bin/cordal"), ["--help"]);
  await writeFile(join(tempRoot, "cordal-help.txt"), help.stdout);
  if (help.status !== 0) {
    throw new Error(`installed cordal failed\n${help.stdout}\n${help.stderr}`);
  }
  if (!help.stdout.includes("Zero-knowledge developer workspace sync")) {
    throw new Error(`installed cordal help was unexpected\n${help.stdout}`);
  }

  await writeFile(
    join(prefix, "bin/cordal"),
    `#!/bin/sh
set -eu
i=0
for arg in "$@"; do
  printf 'ARG[%s]=%s\\n' "$i" "$arg" >> ${shellSingleQuote(logPath)}
  i=$((i + 1))
done
printf 'ENV_CORDAL_AUTH_TOKEN=%s\\n' "\${CORDAL_AUTH_TOKEN:-}" >> ${shellSingleQuote(logPath)}
`,
    { mode: 0o755 },
  );

  const open = await run("open", [approvalUrl]);
  if (open.status !== 0) {
    throw new Error(`open failed\n${open.stdout}\n${open.stderr}`);
  }

  const log = await waitForDispatch(logPath, approvalUrl);
  if (!log.includes("ARG[1]=approve-join-link")) {
    throw new Error(`handler did not invoke approve-join-link\n${log}`);
  }
  if (log.includes("ARG[3]=--auth-token")) {
    throw new Error(
      `handler leaked auth token through process arguments\n${log}`,
    );
  }
  if (!log.includes("ENV_CORDAL_AUTH_TOKEN=mock_user_url_handler_smoke")) {
    throw new Error(
      `handler did not pass auth token through local env\n${log}`,
    );
  }
  if (approvalUrl.includes("mock_user_url_handler_smoke")) {
    throw new Error("approval URL contains auth token");
  }

  const rejectedUrl =
    `${scheme}://approve-join?auth_token=leaked&` +
    "recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N";
  await assertRejectsSecretUrl(
    join(prefix, "bin/cordal-url-handler"),
    rejectedUrl,
    logPath,
  );
  const encodedRejectedUrl =
    `${scheme}://approve-join?auth%5Ftoken=leaked&` +
    "recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N";
  await assertRejectsSecretUrl(
    join(prefix, "bin/cordal-url-handler"),
    encodedRejectedUrl,
    logPath,
  );

  const packageReleaseLog = await readFile(
    join(tempRoot, "package-release.log"),
    "utf8",
  );
  if (!packageReleaseLog.includes("cordal-0.0.0-macos-url-smoke")) {
    throw new Error(
      "macOS URL handler smoke did not package release artifacts",
    );
  }

  console.log(`macOS cordal://${scheme} dispatch smoke passed`);
} finally {
  await run(
    "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
    ["-u", appDir],
  );
  await rm(appDir, { recursive: true, force: true });
  await rm(tempRoot, { recursive: true, force: true });
}
