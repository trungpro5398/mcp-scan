import type { ScanResult } from "../utils/severity.js";

export function renderJsonReport(result: ScanResult): string {
  return JSON.stringify(result, null, 2);
}
