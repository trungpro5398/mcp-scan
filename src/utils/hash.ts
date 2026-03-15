import { createHash } from "node:crypto";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { homedir } from "node:os";

const STORE_DIR = join(homedir(), ".mcp-scan");
const HASH_FILE = join(STORE_DIR, "tool-hashes.json");

export type ToolHashStore = Record<string, Record<string, string>>;

export function hashToolDescription(description: string): string {
  return createHash("sha256").update(description).digest("hex").slice(0, 16);
}

export async function loadHashStore(): Promise<ToolHashStore> {
  try {
    const data = await readFile(HASH_FILE, "utf-8");
    return JSON.parse(data) as ToolHashStore;
  } catch {
    return {};
  }
}

export async function saveHashStore(store: ToolHashStore): Promise<void> {
  await mkdir(STORE_DIR, { recursive: true });
  await writeFile(HASH_FILE, JSON.stringify(store, null, 2));
}
