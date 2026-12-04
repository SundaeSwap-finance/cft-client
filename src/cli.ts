/**
 * The entry point. testkit-js writes a log directory into the working directory as it loads, so the commands
 * load only after moving into the state directory; a relative mnemonic file is resolved first.
 */

import { mkdirSync } from "node:fs";
import path from "node:path";
import { STATE_DIR } from "./config.ts";

if (process.env.CFT_MNEMONIC_FILE !== undefined) process.env.CFT_MNEMONIC_FILE = path.resolve(process.env.CFT_MNEMONIC_FILE);
mkdirSync(STATE_DIR, { recursive: true });
process.chdir(STATE_DIR);

const { main, UsageError } = await import("./main.ts");
try {
  await main(process.argv.slice(2));
  process.exit(0);
} catch (error) {
  if (error instanceof UsageError) console.error(error.message);
  else console.error(error);
  process.exit(1);
}
