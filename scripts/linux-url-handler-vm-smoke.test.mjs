import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const script = await readFile(
  new URL("./linux-url-handler-vm-smoke.mjs", import.meta.url),
  "utf8",
);
const packageJson = JSON.parse(
  await readFile(new URL("../package.json", import.meta.url), "utf8"),
);

assert.match(
  script,
  /limactl/,
  "Linux VM URL handler smoke should run against a real Lima VM",
);
assert.match(
  script,
  /scripts\/package-release\.sh/,
  "Linux VM URL handler smoke should package the current Linux binaries before install",
);
assert.match(
  script,
  /xdg-mime query default "x-scheme-handler\/\$scheme"/,
  "Linux VM URL handler smoke should verify the xdg MIME association",
);
assert.match(
  script,
  /gio open/,
  "Linux VM URL handler smoke should dispatch through the OS URL opener",
);
assert.match(
  script,
  /cordal-url-handler\.desktop/,
  "Linux VM URL handler smoke should inspect the packaged desktop handler",
);
assert.match(
  script,
  /auth%5Ftoken/,
  "Linux VM URL handler smoke should reject percent-encoded auth-token parameters",
);
assert.doesNotMatch(
  script,
  /assert_blocked_dispatch "\$\{scheme\}:\/\//,
  "Linux VM URL handler smoke should not let JS template interpolation build remote Bash URLs",
);
assert.doesNotMatch(
  script,
  /Access Key|Secret:|R2_SECRET|SECRET_ACCESS_KEY/,
  "Linux VM URL handler smoke must not embed cloud credentials",
);

assert.equal(
  packageJson.scripts["linux-url-handler-vm:test"],
  "node scripts/linux-url-handler-vm-smoke.test.mjs",
);
assert.equal(
  packageJson.scripts["linux-url-handler-vm:smoke"],
  "node scripts/linux-url-handler-vm-smoke.mjs",
);
assert.match(packageJson.scripts.test, /pnpm linux-url-handler-vm:test/);
