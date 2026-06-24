import assert from "node:assert/strict";
import {
  mkdtemp,
  mkdir,
  readFile,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";

const repoRoot = new URL("..", import.meta.url);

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

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function parsePackageManifest(text) {
  const metadata = {};
  const files = new Map();
  let inFiles = false;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    if (line === "files:") {
      inFiles = true;
      continue;
    }
    if (!inFiles) {
      const [key, ...valueParts] = line.split("=");
      metadata[key] = valueParts.join("=");
      continue;
    }
    const [sha256, mode, size, path, extra] = line.split(" ");
    assert.equal(
      extra,
      undefined,
      `manifest path must not contain spaces: ${line}`,
    );
    files.set(path, {
      sha256,
      mode,
      size: Number(size),
    });
  }
  return { metadata, files };
}

async function createFixtureBinaries(root) {
  const binDir = join(root, "bin");
  await mkdir(binDir, { recursive: true });
  await writeFile(join(binDir, "cordal"), "#!/bin/sh\nexit 0\n", {
    mode: 0o755,
  });
  await writeFile(join(binDir, "cordal-daemon"), "#!/bin/sh\nexit 0\n", {
    mode: 0o755,
  });
  await writeFile(
    join(binDir, "cordal.exe"),
    [
      "#!/bin/sh",
      "set -eu",
      'if [ -n "${CORDAL_WINDOWS_INSTALLER_ARGS:-}" ]; then',
      '  printf "%s\\n" "$@" > "$CORDAL_WINDOWS_INSTALLER_ARGS"',
      "fi",
      'if [ -n "${CORDAL_WINDOWS_INSTALLER_ENV:-}" ]; then',
      '  printf "%s\\n" "${CORDAL_AUTH_TOKEN:-}" > "$CORDAL_WINDOWS_INSTALLER_ENV"',
      "fi",
      'exit "${CORDAL_WINDOWS_INSTALLER_EXIT_CODE:-0}"',
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  await writeFile(join(binDir, "cordal-daemon.exe"), "#!/bin/sh\nexit 0\n", {
    mode: 0o755,
  });
  return binDir;
}

const tempRoot = await mkdtemp(join(tmpdir(), "cordal-release-test-"));
try {
  const binDir = await createFixtureBinaries(tempRoot);
  const outDir = join(tempRoot, "out");
  const sourceRevision = "60d424e0000000000000000000000000000000000";

  const unsigned = await run("bash", [
    "scripts/package-release.sh",
    "--version",
    "0.0.0-test",
    "--target",
    "aarch64-apple-darwin",
    "--binary-dir",
    binDir,
    "--out-dir",
    outDir,
  ]);
  assert.notEqual(
    unsigned.status,
    0,
    "unsigned package should require explicit acknowledgement",
  );
  assert.match(unsigned.stderr, /Refusing unsigned release package/);

  const weakSignerPath = join(tempRoot, "weak signer.sh");
  await writeFile(
    weakSignerPath,
    [
      "#!/bin/sh",
      "set -eu",
      'printf "\\n# weakly signed %s %s\\n" "$CORDAL_SIGNING_VERSION" "$CORDAL_SIGNING_TARGET" >> "$CORDAL_SIGNING_STAGE/bin/cordal"',
      'printf "\\n# weakly signed %s %s\\n" "$CORDAL_SIGNING_VERSION" "$CORDAL_SIGNING_TARGET" >> "$CORDAL_SIGNING_STAGE/bin/cordal-daemon"',
      'cat > "$CORDAL_SIGNING_EVIDENCE_JSON" <<JSON',
      '{"tool":"fixture-signer","version":"0.0.0-test","target":"aarch64-apple-darwin","files":["bin/cordal","bin/cordal-daemon"]}',
      "JSON",
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  const weakSignedOutDir = join(tempRoot, "weak-signed-out");
  const weakSigned = await run("bash", [
    "scripts/package-release.sh",
    "--version",
    "0.0.0-test",
    "--target",
    "aarch64-apple-darwin",
    "--binary-dir",
    binDir,
    "--out-dir",
    weakSignedOutDir,
    "--source-revision",
    sourceRevision,
    "--sign-command",
    weakSignerPath,
  ]);
  assert.notEqual(
    weakSigned.status,
    0,
    "macOS signing must require notarization evidence",
  );
  assert.match(weakSigned.stderr, /notarization/i);

  const signerPath = join(tempRoot, "fixture signer.sh");
  await writeFile(
    signerPath,
    [
      "#!/bin/sh",
      "set -eu",
      'test -n "$CORDAL_SIGNING_STAGE"',
      'test -n "$CORDAL_SIGNING_EVIDENCE_JSON"',
      'test -n "$CORDAL_SIGNING_SOURCE_REVISION"',
      'printf "\\n# signed %s %s\\n" "$CORDAL_SIGNING_VERSION" "$CORDAL_SIGNING_TARGET" >> "$CORDAL_SIGNING_STAGE/bin/cordal"',
      'printf "\\n# signed %s %s\\n" "$CORDAL_SIGNING_VERSION" "$CORDAL_SIGNING_TARGET" >> "$CORDAL_SIGNING_STAGE/bin/cordal-daemon"',
      'cat > "$CORDAL_SIGNING_EVIDENCE_JSON" <<JSON',
      '{"schemaVersion":1,"tool":"fixture-signer","version":"0.0.0-test","target":"aarch64-apple-darwin","platform":"macos","sourceRevision":"$CORDAL_SIGNING_SOURCE_REVISION","signedFiles":["bin/cordal","bin/cordal-daemon"],"codeSigning":{"status":"signed","identity":"Developer ID Application: Cordal Test","teamId":"ABCDE12345","certificateSha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"notarization":{"status":"accepted","requestId":"notary-fixture-request","stapled":true}}',
      "JSON",
      "",
    ].join("\n"),
    { mode: 0o755 },
  );

  const signedOutDir = join(tempRoot, "signed-out");
  const signedPackaged = await run("bash", [
    "scripts/package-release.sh",
    "--version",
    "0.0.0-test",
    "--target",
    "aarch64-apple-darwin",
    "--binary-dir",
    binDir,
    "--out-dir",
    signedOutDir,
    "--source-revision",
    sourceRevision,
    "--sign-command",
    signerPath,
  ]);
  assert.equal(signedPackaged.status, 0, signedPackaged.stderr);
  const signedManifestPath = join(
    signedOutDir,
    "cordal-0.0.0-test-aarch64-apple-darwin.manifest.json",
  );
  const signedManifest = JSON.parse(await readFile(signedManifestPath, "utf8"));
  assert.equal(signedManifest.signing.mode, "external");
  assert.equal(signedManifest.signing.command, "fixture signer.sh");
  assert.equal(signedManifest.sourceRevision, sourceRevision);
  assert.deepEqual(signedManifest.packageManifest, {
    path: "PACKAGE-MANIFEST",
    sha256: signedManifest.packageManifest.sha256,
  });
  assert.deepEqual(signedManifest.signing.evidence, {
    schemaVersion: 1,
    tool: "fixture-signer",
    version: "0.0.0-test",
    target: "aarch64-apple-darwin",
    platform: "macos",
    sourceRevision,
    signedFiles: ["bin/cordal", "bin/cordal-daemon"],
    codeSigning: {
      status: "signed",
      identity: "Developer ID Application: Cordal Test",
      teamId: "ABCDE12345",
      certificateSha256:
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    },
    notarization: {
      status: "accepted",
      requestId: "notary-fixture-request",
      stapled: true,
    },
  });

  const signedExtractDir = join(tempRoot, "signed-extract");
  await mkdir(signedExtractDir);
  const signedExtract = await run("tar", [
    "-xzf",
    join(signedOutDir, signedManifest.archive.name),
    "-C",
    signedExtractDir,
  ]);
  assert.equal(signedExtract.status, 0, signedExtract.stderr);
  const signedPackageRoot = join(
    signedExtractDir,
    "cordal-0.0.0-test-aarch64-apple-darwin",
  );
  const signedCli = await readFile(
    join(signedPackageRoot, "bin/cordal"),
    "utf8",
  );
  assert.match(signedCli, /# signed 0\.0\.0-test aarch64-apple-darwin/);
  const signedReadme = await readFile(
    join(signedPackageRoot, "README.txt"),
    "utf8",
  );
  assert.match(signedReadme, /externally signed/);
  const signedPackageManifestBytes = await readFile(
    join(signedPackageRoot, "PACKAGE-MANIFEST"),
  );
  assert.equal(
    sha256Hex(signedPackageManifestBytes),
    signedManifest.packageManifest.sha256,
  );

  const leakySignerPath = join(tempRoot, "leaky signer.sh");
  await writeFile(
    leakySignerPath,
    [
      "#!/bin/sh",
      "set -eu",
      'printf "unexpected\\n" > "$CORDAL_SIGNING_STAGE/unexpected-file.txt"',
      'cat > "$CORDAL_SIGNING_EVIDENCE_JSON" <<JSON',
      '{"tool":"leaky-signer"}',
      "JSON",
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  const leakySignedOutDir = join(tempRoot, "leaky-signed-out");
  const leakySigned = await run("bash", [
    "scripts/package-release.sh",
    "--version",
    "0.0.0-test",
    "--target",
    "aarch64-apple-darwin",
    "--binary-dir",
    binDir,
    "--out-dir",
    leakySignedOutDir,
    "--source-revision",
    sourceRevision,
    "--sign-command",
    leakySignerPath,
  ]);
  assert.notEqual(leakySigned.status, 0);
  assert.match(leakySigned.stderr, /Unexpected package file set/);
  assert.match(leakySigned.stderr, /unexpected-file\.txt/);

  const packaged = await run("bash", [
    "scripts/package-release.sh",
    "--version",
    "0.0.0-test",
    "--target",
    "aarch64-apple-darwin",
    "--binary-dir",
    binDir,
    "--out-dir",
    outDir,
    "--source-revision",
    sourceRevision,
    "--allow-unsigned",
  ]);
  assert.equal(packaged.status, 0, packaged.stderr);

  const manifestPath = join(
    outDir,
    "cordal-0.0.0-test-aarch64-apple-darwin.manifest.json",
  );
  const manifest = JSON.parse(await readFile(manifestPath, "utf8"));
  assert.equal(manifest.product, "cordal");
  assert.equal(manifest.version, "0.0.0-test");
  assert.equal(manifest.target, "aarch64-apple-darwin");
  assert.equal(manifest.sourceRevision, sourceRevision);
  assert.equal(manifest.packageManifest.path, "PACKAGE-MANIFEST");
  assert.equal(manifest.signing.mode, "unsigned");
  assert.equal(manifest.signing.allowedBy, "--allow-unsigned");
  assert.deepEqual(
    manifest.serviceTemplates.sort(),
    [
      "install/linux/cordal.service",
      "install/macos/cordal.plist",
      "install/windows/cordal-service.xml",
    ].sort(),
  );
  assert.deepEqual(
    manifest.urlHandlerTemplates.sort(),
    [
      "install/linux/cordal-url-handler.desktop",
      "install/macos/cordal-url-handler.plist",
      "install/windows/cordal-url-handler.reg",
    ].sort(),
  );
  assert.deepEqual(
    manifest.binaries.sort(),
    ["bin/cordal", "bin/cordal-daemon"].sort(),
  );

  const archivePath = join(outDir, manifest.archive.name);
  await stat(archivePath);
  const archiveBytes = await readFile(archivePath);
  assert.equal(
    createHash("sha256").update(archiveBytes).digest("hex"),
    manifest.archive.sha256,
  );

  const listing = await run("tar", ["-tzf", archivePath]);
  assert.equal(listing.status, 0, listing.stderr);
  const entries = listing.stdout.trim().split("\n").sort();
  assert(
    entries.includes("cordal-0.0.0-test-aarch64-apple-darwin/bin/cordal"),
  );
  assert(
    entries.includes(
      "cordal-0.0.0-test-aarch64-apple-darwin/bin/cordal-daemon",
    ),
  );
  assert(
    entries.includes(
      "cordal-0.0.0-test-aarch64-apple-darwin/install/macos/cordal.plist",
    ),
  );
  assert(
    entries.includes(
      "cordal-0.0.0-test-aarch64-apple-darwin/install/macos/cordal-url-handler.plist",
    ),
  );
  assert(
    entries.includes(
      "cordal-0.0.0-test-aarch64-apple-darwin/install/linux/cordal-url-handler.desktop",
    ),
  );
  assert(
    entries.includes(
      "cordal-0.0.0-test-aarch64-apple-darwin/install/windows/cordal-url-handler.reg",
    ),
  );
  assert(
    entries.includes(
      "cordal-0.0.0-test-aarch64-apple-darwin/scripts/install-cordal.sh",
    ),
  );
  assert(
    entries.includes(
      "cordal-0.0.0-test-aarch64-apple-darwin/PACKAGE-MANIFEST",
    ),
  );
  assert(!listing.stdout.includes(".env"));
  assert(!listing.stdout.includes("target/"));

  const extractDir = join(tempRoot, "extract");
  await mkdir(extractDir);
  const extract = await run("tar", ["-xzf", archivePath, "-C", extractDir]);
  assert.equal(extract.status, 0, extract.stderr);
  const packageRoot = join(
    extractDir,
    "cordal-0.0.0-test-aarch64-apple-darwin",
  );
  const packageManifestBytes = await readFile(
    join(packageRoot, "PACKAGE-MANIFEST"),
  );
  assert.equal(
    sha256Hex(packageManifestBytes),
    manifest.packageManifest.sha256,
  );
  const packageManifest = parsePackageManifest(
    packageManifestBytes.toString("utf8"),
  );
  assert.equal(packageManifest.metadata.product, "cordal");
  assert.equal(packageManifest.metadata.version, "0.0.0-test");
  assert.equal(packageManifest.metadata.target, "aarch64-apple-darwin");
  const cliManifestEntry = packageManifest.files.get("bin/cordal");
  assert.equal(cliManifestEntry.mode, "0755");
  assert.equal(
    cliManifestEntry.sha256,
    sha256Hex(await readFile(join(packageRoot, "bin/cordal"))),
  );
  assert.equal(
    packageManifest.files.get("scripts/install-cordal.sh").sha256,
    sha256Hex(await readFile(join(packageRoot, "scripts/install-cordal.sh"))),
  );
  const installDryRun = await run("bash", [
    join(packageRoot, "scripts/install-cordal.sh"),
    "--package-root",
    packageRoot,
    "--prefix",
    join(tempRoot, "install-root"),
    "--dry-run",
  ]);
  assert.equal(installDryRun.status, 0, installDryRun.stderr);
  assert.match(installDryRun.stdout, /Would create .+install-root\/bin/);
  assert.match(
    installDryRun.stdout,
    /Would run: install -m 0755 .+\/bin\/cordal .+\/bin\/cordal/,
  );
  assert.doesNotMatch(installDryRun.stdout, /install-service/);

  const missingServicePaths = await run("bash", [
    join(packageRoot, "scripts/install-cordal.sh"),
    "--package-root",
    packageRoot,
    "--prefix",
    join(tempRoot, "install-root"),
    "--install-service",
    "--dry-run",
  ]);
  assert.notEqual(missingServicePaths.status, 0);
  assert.match(
    missingServicePaths.stderr,
    /requires --workspace and --state-dir/,
  );

  const serviceDryRun = await run("bash", [
    join(packageRoot, "scripts/install-cordal.sh"),
    "--package-root",
    packageRoot,
    "--prefix",
    join(tempRoot, "install-root"),
    "--install-service",
    "--workspace",
    join(tempRoot, "workspace"),
    "--state-dir",
    join(tempRoot, "state"),
    "--api-base-url",
    "https://api.cordal.test",
    "--auth-token",
    "mock_user_release_service",
    "--dry-run",
  ]);
  assert.equal(serviceDryRun.status, 0, serviceDryRun.stderr);
  assert.match(serviceDryRun.stdout, /install-service/);
  assert.match(
    serviceDryRun.stdout,
    /--api-base-url https:\/\/api\.cordal\.test/,
  );
  assert.match(serviceDryRun.stdout, /CORDAL_AUTH_TOKEN=\\?\[redacted\\?\]/);
  assert.doesNotMatch(serviceDryRun.stdout, /mock_user_release_service/);

  const urlHandlerDryRun = await run("bash", [
    join(packageRoot, "scripts/install-cordal.sh"),
    "--package-root",
    packageRoot,
    "--prefix",
    join(tempRoot, "install-root"),
    "--register-url-handler",
    "--auth-token",
    "mock_user_release_url_handler",
    "--dry-run",
  ]);
  assert.equal(urlHandlerDryRun.status, 0, urlHandlerDryRun.stderr);
  assert.match(
    urlHandlerDryRun.stdout,
    /Would write Cordal URL handler wrapper/,
  );
  assert.match(
    urlHandlerDryRun.stdout,
    /Would register cordal:\/\/ URL handler/,
  );
  assert.doesNotMatch(urlHandlerDryRun.stdout, /mock_user_release_url_handler/);
  assert.doesNotMatch(
    urlHandlerDryRun.stdout,
    /auth-token mock_user_release_url_handler/,
  );

  const handlerHome = join(tempRoot, "handler-home");
  await mkdir(handlerHome);
  const handlerConfigHome = join(handlerHome, ".config");
  const handlerDataHome = join(handlerHome, ".local/share");
  const handlerPrefix = join(tempRoot, "handler-install-root");
  const fixtureFallbackPath = join(tempRoot, "fixture fallback keys");
  const fixtureFallbackKeyHex =
    "0909090909090909090909090909090909090909090909090909090909090909";
  const urlHandlerInstall = await run(
    "bash",
    [
      join(packageRoot, "scripts/install-cordal.sh"),
      "--package-root",
      packageRoot,
      "--prefix",
      handlerPrefix,
      "--register-url-handler",
      "--auth-token",
      "mock_user_release_url_handler",
    ],
    {
      env: {
        HOME: handlerHome,
        XDG_CONFIG_HOME: handlerConfigHome,
        XDG_DATA_HOME: handlerDataHome,
        CORDAL_URL_HANDLER_SCHEME: "cordal-smoke",
        CORDAL_URL_HANDLER_APP_NAME: "Cordal URL Handler Smoke",
        CORDAL_URL_HANDLER_BUNDLE_ID: "com.cordal.url-handler-smoke",
        CORDAL_SKIP_URL_HANDLER_REGISTER: "1",
        CORDAL_SECURE_STORE_FALLBACK_PATH: fixtureFallbackPath,
        CORDAL_SECURE_STORE_FALLBACK_KEY_HEX: fixtureFallbackKeyHex,
        CORDAL_SECURE_STORE_FALLBACK_CONFIRM: "1",
      },
    },
  );
  assert.equal(urlHandlerInstall.status, 0, urlHandlerInstall.stderr);
  assert.match(
    urlHandlerInstall.stdout,
    /Cordal cordal-smoke:\/\/ URL handler registered for this user/,
  );
  assert.doesNotMatch(
    urlHandlerInstall.stdout,
    /mock_user_release_url_handler/,
  );

  const handlerWrapper = await readFile(
    join(handlerPrefix, "bin/cordal-url-handler"),
    "utf8",
  );
  assert.match(handlerWrapper, /security approve-join-link/);
  assert.match(handlerWrapper, /url-handler\.env/);
  assert.doesNotMatch(handlerWrapper, /--auth-token/);
  assert.doesNotMatch(handlerWrapper, /mock_user_release_url_handler/);
  const handlerEnv = await readFile(
    join(handlerConfigHome, "cordal/url-handler.env"),
    "utf8",
  );
  assert.match(handlerEnv, /CORDAL_AUTH_TOKEN=/);
  assert.match(handlerEnv, /mock_user_release_url_handler/);
  assert.match(handlerEnv, /CORDAL_SECURE_STORE_FALLBACK_PATH=/);
  assert.match(handlerEnv, /fixture fallback keys/);
  assert.match(handlerEnv, /CORDAL_SECURE_STORE_FALLBACK_KEY_HEX=/);
  assert.match(handlerEnv, new RegExp(fixtureFallbackKeyHex));
  assert.match(handlerEnv, /CORDAL_SECURE_STORE_FALLBACK_CONFIRM='1'/);

  if (process.platform === "darwin") {
    const plist = await readFile(
      join(
        handlerHome,
        "Applications/Cordal URL Handler Smoke.app/Contents/Info.plist",
      ),
      "utf8",
    );
    assert.match(plist, /CFBundleURLSchemes/);
    assert.match(plist, /cordal-smoke/);
    assert.match(plist, /com\.cordal\.url-handler-smoke/);
    const appleScript = await readFile(
      join(
        handlerHome,
        "Applications/Cordal URL Handler Smoke.app/Contents/Resources/Scripts/main.scpt",
      ),
    );
    assert(appleScript.length > 0);
  } else if (process.platform === "linux") {
    const desktop = await readFile(
      join(handlerDataHome, "applications/cordal-url-handler.desktop"),
      "utf8",
    );
    assert.match(desktop, /MimeType=x-scheme-handler\/cordal-smoke;/);
    assert.match(desktop, /Exec="[^"\n]*\/cordal-url-handler" %u/);
  }

  const windowsUrlHandlerDryRun = await run("pwsh", [
    "-NoProfile",
    "-File",
    join(packageRoot, "scripts/install-cordal.ps1"),
    "-PackageRoot",
    packageRoot,
    "-InstallDir",
    join(tempRoot, "windows-install-root"),
    "-RegisterUrlHandler",
    "-UrlHandlerScheme",
    "cordal-win-smoke",
    "-AuthToken",
    "mock_user_release_windows_url_handler",
    "-DryRun",
  ]);
  assert.equal(
    windowsUrlHandlerDryRun.status,
    0,
    windowsUrlHandlerDryRun.stderr,
  );
  assert.match(
    windowsUrlHandlerDryRun.stdout,
    /Would write Cordal URL handler wrapper/,
  );
  assert.match(
    windowsUrlHandlerDryRun.stdout,
    /Would register cordal-win-smoke:\/\/ URL handler/,
  );
  assert.doesNotMatch(
    windowsUrlHandlerDryRun.stdout,
    /mock_user_release_windows_url_handler/,
  );

  const tamperedCliBytes = Buffer.from(
    await readFile(join(packageRoot, "bin/cordal")),
  );
  tamperedCliBytes[tamperedCliBytes.length - 1] =
    tamperedCliBytes[tamperedCliBytes.length - 1] === 0x0a ? 0x20 : 0x0a;
  await writeFile(join(packageRoot, "bin/cordal"), tamperedCliBytes, {
    mode: 0o755,
  });
  const tamperedInstall = await run("bash", [
    join(packageRoot, "scripts/install-cordal.sh"),
    "--package-root",
    packageRoot,
    "--prefix",
    join(tempRoot, "tampered-install-root"),
    "--dry-run",
  ]);
  assert.notEqual(tamperedInstall.status, 0);
  assert.match(
    tamperedInstall.stderr,
    /Package manifest hash mismatch for bin\/cordal/,
  );

  const windowsOutDir = join(tempRoot, "windows-out");
  const windowsPackaged = await run("bash", [
    "scripts/package-release.sh",
    "--version",
    "0.0.0-test",
    "--target",
    "x86_64-pc-windows-msvc",
    "--binary-dir",
    binDir,
    "--out-dir",
    windowsOutDir,
    "--source-revision",
    sourceRevision,
    "--allow-unsigned",
  ]);
  assert.equal(windowsPackaged.status, 0, windowsPackaged.stderr);

  const windowsExtractDir = join(tempRoot, "windows-extract");
  await mkdir(windowsExtractDir);
  const windowsExtract = await run("tar", [
    "-xzf",
    join(windowsOutDir, "cordal-0.0.0-test-x86_64-pc-windows-msvc.tar.gz"),
    "-C",
    windowsExtractDir,
  ]);
  assert.equal(windowsExtract.status, 0, windowsExtract.stderr);
  const windowsPackageRoot = join(
    windowsExtractDir,
    "cordal-0.0.0-test-x86_64-pc-windows-msvc",
  );
  const windowsInstallRoot = join(tempRoot, "Windows Install Root");
  const windowsLocalAppData = join(tempRoot, "Windows Local AppData");
  const windowsRegistryFile = join(tempRoot, "cordal-win-smoke.reg");
  const windowsInstallArgs = join(tempRoot, "windows-install-service-args.txt");
  const windowsInstallEnv = join(tempRoot, "windows-install-service-env.txt");
  const windowsHandlerArgs = join(tempRoot, "windows-url-handler-args.txt");
  const windowsHandlerEnv = join(tempRoot, "windows-url-handler-env.txt");
  const windowsHandlerRecord = join(tempRoot, "windows-url-handler-record.txt");
  const windowsFailingHandlerRecord = join(
    tempRoot,
    "windows-url-handler-failing-record.txt",
  );
  const windowsBlockedHandlerArgs = join(
    tempRoot,
    "windows-url-handler-blocked-args.txt",
  );
  const windowsEncodedBlockedHandlerArgs = join(
    tempRoot,
    "windows-url-handler-encoded-blocked-args.txt",
  );
  const windowsInstall = await run(
    "pwsh",
    [
      "-NoProfile",
      "-File",
      join(windowsPackageRoot, "scripts/install-cordal.ps1"),
      "-PackageRoot",
      windowsPackageRoot,
      "-InstallDir",
      windowsInstallRoot,
      "-InstallService",
      "-Workspace",
      "C:\\Users\\Cordal\\Workspace",
      "-StateDir",
      "C:\\Users\\Cordal\\AppData\\Local\\Cordal\\State",
      "-ApiBaseUrl",
      "https://api.cordal.test",
      "-RegisterUrlHandler",
      "-UrlHandlerScheme",
      "cordal-win-smoke",
      "-UrlHandlerRegistryFile",
      windowsRegistryFile,
      "-AuthToken",
      "mock_user_release_windows_url_handler",
    ],
    {
      env: {
        LOCALAPPDATA: windowsLocalAppData,
        CORDAL_WINDOWS_INSTALLER_ARGS: windowsInstallArgs,
        CORDAL_WINDOWS_INSTALLER_ENV: windowsInstallEnv,
        CORDAL_SECURE_STORE_FALLBACK_PATH: fixtureFallbackPath,
        CORDAL_SECURE_STORE_FALLBACK_KEY_HEX: fixtureFallbackKeyHex,
        CORDAL_SECURE_STORE_FALLBACK_CONFIRM: "1",
      },
    },
  );
  assert.equal(windowsInstall.status, 0, windowsInstall.stderr);
  assert.match(
    windowsInstall.stdout,
    /Cordal cordal-win-smoke:\/\/ URL handler registry export written/,
  );
  assert.doesNotMatch(
    windowsInstall.stdout,
    /mock_user_release_windows_url_handler/,
  );

  const installedWindowsHandler = await readFile(
    join(windowsInstallRoot, "bin/cordal-url-handler.ps1"),
    "utf8",
  );
  assert.match(installedWindowsHandler, /security", "approve-join-link"/);
  assert.doesNotMatch(installedWindowsHandler, /--auth-token/);
  assert.doesNotMatch(
    installedWindowsHandler,
    /mock_user_release_windows_url_handler/,
  );
  const installedWindowsEnv = await readFile(
    join(windowsLocalAppData, "Cordal/url-handler.env.ps1"),
    "utf8",
  );
  assert.match(installedWindowsEnv, /CORDAL_AUTH_TOKEN/);
  assert.match(installedWindowsEnv, /mock_user_release_windows_url_handler/);
  assert.match(installedWindowsEnv, /CORDAL_SECURE_STORE_FALLBACK_PATH/);
  assert.match(installedWindowsEnv, /fixture fallback keys/);
  assert.match(installedWindowsEnv, /CORDAL_SECURE_STORE_FALLBACK_KEY_HEX/);
  assert.match(installedWindowsEnv, new RegExp(fixtureFallbackKeyHex));
  assert.match(installedWindowsEnv, /CORDAL_SECURE_STORE_FALLBACK_CONFIRM/);
  const registryExport = await readFile(windowsRegistryFile, "utf8");
  assert.match(registryExport, /Windows Registry Editor Version 5\.00/);
  assert.match(
    registryExport,
    /\[HKEY_CURRENT_USER\\Software\\Classes\\cordal-win-smoke\]/,
  );
  assert.match(registryExport, /"URL Protocol"=""/);
  assert.match(registryExport, /cordal-url-handler\.ps1/);
  assert.match(registryExport, /-NonInteractive/);
  assert.doesNotMatch(registryExport, /mock_user_release_windows_url_handler/);
  const recordedWindowsArgs = (
    await readFile(windowsInstallArgs, "utf8")
  ).trim();
  assert.match(recordedWindowsArgs, /^install-service\n/);
  assert.match(
    recordedWindowsArgs,
    /--api-base-url\nhttps:\/\/api\.cordal\.test/,
  );
  assert.doesNotMatch(recordedWindowsArgs, /--auth-token/);
  assert.doesNotMatch(
    recordedWindowsArgs,
    /mock_user_release_windows_url_handler/,
  );
  assert.equal(
    (await readFile(windowsInstallEnv, "utf8")).trim(),
    "mock_user_release_windows_url_handler",
  );

  const windowsApprovalUrl =
    "cordal-win-smoke://approve-join?workspace_id=wsp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&scope_id=scp_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N&key_generation=1";
  const windowsHandlerDispatch = await run(
    "pwsh",
    [
      "-NoProfile",
      "-File",
      join(windowsInstallRoot, "bin/cordal-url-handler.ps1"),
      windowsApprovalUrl,
    ],
    {
      env: {
        CORDAL_WINDOWS_INSTALLER_ARGS: windowsHandlerArgs,
        CORDAL_WINDOWS_INSTALLER_ENV: windowsHandlerEnv,
        CORDAL_URL_HANDLER_RECORD_PATH: windowsHandlerRecord,
      },
    },
  );
  assert.equal(windowsHandlerDispatch.status, 0, windowsHandlerDispatch.stderr);
  assert.doesNotMatch(
    `${windowsHandlerDispatch.stdout}\n${windowsHandlerDispatch.stderr}`,
    /mock_user_release_windows_url_handler/,
  );
  const recordedWindowsHandlerArgs = (
    await readFile(windowsHandlerArgs, "utf8")
  ).trim();
  assert.match(recordedWindowsHandlerArgs, /^security\napprove-join-link\n/);
  assert(recordedWindowsHandlerArgs.includes(windowsApprovalUrl));
  assert.doesNotMatch(recordedWindowsHandlerArgs, /--auth-token/);
  assert.doesNotMatch(
    recordedWindowsHandlerArgs,
    /mock_user_release_windows_url_handler/,
  );
  assert.equal(
    (await readFile(windowsHandlerEnv, "utf8")).trim(),
    "mock_user_release_windows_url_handler",
  );
  const recordedWindowsHandlerDispatch = await readFile(
    windowsHandlerRecord,
    "utf8",
  );
  assert.match(recordedWindowsHandlerDispatch, /scheme=cordal-win-smoke/);
  assert.match(recordedWindowsHandlerDispatch, /url_sha256=[0-9a-f]{64}/);
  assert.match(recordedWindowsHandlerDispatch, /cordal_start=1/);
  assert.match(recordedWindowsHandlerDispatch, /cordal_exit=0/);
  assert.doesNotMatch(recordedWindowsHandlerDispatch, /approve-join/);
  assert.doesNotMatch(
    recordedWindowsHandlerDispatch,
    /mock_user_release_windows_url_handler/,
  );

  const failingWindowsHandlerDispatch = await run(
    "pwsh",
    [
      "-NoProfile",
      "-File",
      join(windowsInstallRoot, "bin/cordal-url-handler.ps1"),
      windowsApprovalUrl,
    ],
    {
      env: {
        CORDAL_WINDOWS_INSTALLER_EXIT_CODE: "7",
        CORDAL_URL_HANDLER_RECORD_PATH: windowsFailingHandlerRecord,
      },
    },
  );
  assert.equal(
    failingWindowsHandlerDispatch.status,
    7,
    "Windows URL handler must propagate cordal.exe failures",
  );
  const recordedFailingWindowsHandlerDispatch = await readFile(
    windowsFailingHandlerRecord,
    "utf8",
  );
  assert.match(recordedFailingWindowsHandlerDispatch, /cordal_exit=7/);
  assert.doesNotMatch(recordedFailingWindowsHandlerDispatch, /approve-join/);
  assert.doesNotMatch(
    recordedFailingWindowsHandlerDispatch,
    /mock_user_release_windows_url_handler/,
  );

  const rejectedWindowsUrl =
    "cordal-win-smoke://approve-join?auth_token=leaked&recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N";
  const rejectedWindowsHandlerDispatch = await run(
    "pwsh",
    [
      "-NoProfile",
      "-File",
      join(windowsInstallRoot, "bin/cordal-url-handler.ps1"),
      rejectedWindowsUrl,
    ],
    {
      env: {
        CORDAL_WINDOWS_INSTALLER_ARGS: windowsBlockedHandlerArgs,
      },
    },
  );
  assert.notEqual(rejectedWindowsHandlerDispatch.status, 0);
  assert.match(
    rejectedWindowsHandlerDispatch.stderr,
    /approval URL must not contain auth tokens or key material/,
  );
  await assert.rejects(
    readFile(windowsBlockedHandlerArgs, "utf8"),
    /ENOENT/,
    "secret-bearing URLs must be rejected before invoking cordal.exe",
  );

  const encodedRejectedWindowsUrl =
    "cordal-win-smoke://approve-join?auth%5Ftoken=leaked&recipient_device_id=dev_01K8Z7VP8Y8H3Y0DXR4Y7K4F6N";
  const encodedRejectedWindowsHandlerDispatch = await run(
    "pwsh",
    [
      "-NoProfile",
      "-File",
      join(windowsInstallRoot, "bin/cordal-url-handler.ps1"),
      encodedRejectedWindowsUrl,
    ],
    {
      env: {
        CORDAL_WINDOWS_INSTALLER_ARGS: windowsEncodedBlockedHandlerArgs,
      },
    },
  );
  assert.notEqual(encodedRejectedWindowsHandlerDispatch.status, 0);
  assert.match(
    encodedRejectedWindowsHandlerDispatch.stderr,
    /approval URL must not contain auth tokens or key material/,
  );
  await assert.rejects(
    readFile(windowsEncodedBlockedHandlerArgs, "utf8"),
    /ENOENT/,
    "encoded secret-bearing URLs must be rejected before invoking cordal.exe",
  );

  const sums = await readFile(join(outDir, "SHA256SUMS"), "utf8");
  assert.match(
    sums,
    new RegExp(`${manifest.archive.sha256}\\s+${manifest.archive.name}`),
  );
} finally {
  await rm(tempRoot, { recursive: true, force: true });
}
