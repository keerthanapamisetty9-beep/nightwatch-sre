import { homedir } from "node:os";
import { resolve } from "node:path";
import { redactSecrets } from "../credentials.js";

const REPO_ROOT = resolve(".");

export function scrubText(value: string): string {
  return redactSecrets(value)
    .split(REPO_ROOT)
    .join("<repo>")
    .split(homedir())
    .join("~");
}
