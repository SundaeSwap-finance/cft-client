/**
 * What the client keeps between runs, in STATE_DIR: the token it deployed last, and the amounts it last knew
 * for each token. An amount is a hint, not the truth: every read checks it against the chain.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { STATE_DIR } from "./config.ts";
import type { Known } from "./token.ts";

const file = (name: string) => path.join(STATE_DIR, name);

function readJson<T>(name: string, fallback: T): T {
  try {
    return JSON.parse(readFileSync(file(name), "utf8")) as T;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return fallback;
    throw error;
  }
}

function writeJson(name: string, value: unknown): void {
  mkdirSync(path.dirname(file(name)), { recursive: true });
  writeFileSync(file(name), `${JSON.stringify(value, null, 2)}\n`);
}

export interface Deployment {
  readonly address: string;
  readonly name: string;
  readonly symbol: string;
  readonly decimals: number;
  readonly txHash: string;
  readonly blockHeight: number;
}

export const lastDeployment = (): Deployment | undefined => readJson<Deployment[]>("deployments.json", []).at(-1);

export function recordDeployment(deployment: Deployment): void {
  writeJson("deployments.json", [...readJson<Deployment[]>("deployments.json", []), deployment]);
}

type KnownJson = { spendable?: string; pending?: string };

export function readKnown(address: string): Known {
  const json = readJson<KnownJson>(path.join("known", `${address}.json`), {});
  return {
    ...(json.spendable === undefined ? {} : { spendable: BigInt(json.spendable) }),
    ...(json.pending === undefined ? {} : { pending: BigInt(json.pending) }),
  };
}

export function writeKnown(address: string, known: Known): void {
  writeJson(path.join("known", `${address}.json`), {
    spendable: known.spendable?.toString(),
    pending: known.pending?.toString(),
  });
}
