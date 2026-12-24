import { spawn } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL(".", import.meta.url)), "..");
const target = process.argv[2];

const defaults = {
  CORDON_ALLOW_UNSIGNED_POLICY: process.env.CORDON_ALLOW_UNSIGNED_POLICY ?? "true",
  CORDON_OPERATOR_TOKEN: process.env.CORDON_OPERATOR_TOKEN ?? "cordon-local-operator",
  CORDON_CLIENT_API_KEY: process.env.CORDON_CLIENT_API_KEY ?? "cordon-local-client",
  CORDON_INTERNAL_TOKEN: process.env.CORDON_INTERNAL_TOKEN ?? "cordon-local-internal",
};

const commands = {
  mock: ["pnpm", "--filter", "@cordon/mock-upstream", "start"],
  control: ["pnpm", "--filter", "@cordon/control-plane", "start"],
  gateway: ["pnpm", "--filter", "@cordon/gateway", "start"],
  dashboard: ["pnpm", "--filter", "@cordon/dashboard", "dev"],
};

const command = commands[target];
if (command === undefined) {
  console.error("usage: node scripts/with-local-env.mjs mock|control|gateway|dashboard");
  process.exit(1);
}

const child = spawn(command[0], command.slice(1), {
  cwd: ROOT,
  stdio: "inherit",
  env: { ...process.env, ...defaults },
  shell: false,
});

child.on("exit", (code) => {
  process.exit(code ?? 1);
});
