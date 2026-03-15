#!/usr/bin/env node

import { program } from "commander";
import ora from "ora";
import chalk from "chalk";
import { scan } from "./scanner/index.js";
import { renderTerminalReport } from "./reporters/terminal.js";
import { renderJsonReport } from "./reporters/json.js";
import { renderMarkdownReport } from "./reporters/markdown.js";
import { Severity } from "./utils/severity.js";

program
  .name("mcp-scan")
  .description("Security scanner for MCP (Model Context Protocol) servers")
  .version("1.0.0")
  .option("--json", "Output results as JSON")
  .option("--markdown", "Output results as Markdown")
  .option("--ci", "CI mode: exit with code 1 if critical/high findings")
  .option("--no-connect", "Skip connecting to servers (config-only scan)")
  .option("--timeout <ms>", "Timeout for server connections in ms", "15000")
  .action(async (options) => {
    const isJson = options.json;
    const isMarkdown = options.markdown;
    const isCi = options.ci;
    const shouldConnect = options.connect !== false;
    const timeout = parseInt(options.timeout, 10);

    // Show spinner only in terminal mode
    let spinner;
    if (!isJson && !isMarkdown) {
      console.log("");
      spinner = ora({
        text: "Scanning MCP configurations...",
        color: "cyan",
      }).start();
    }

    try {
      const result = await scan({
        connect: shouldConnect,
        timeout,
      });

      if (spinner) spinner.stop();

      if (isJson) {
        console.log(renderJsonReport(result));
      } else if (isMarkdown) {
        console.log(renderMarkdownReport(result));
      } else {
        console.log(renderTerminalReport(result));
      }

      // Exit with error code in CI mode if critical/high findings
      if (isCi) {
        if (result.summary.critical > 0 || result.summary.high > 0) {
          process.exit(1);
        }
      }
    } catch (err) {
      if (spinner) spinner.fail("Scan failed");
      console.error(chalk.red(`\nError: ${(err as Error).message}`));
      process.exit(2);
    }
  });

program.parse();
