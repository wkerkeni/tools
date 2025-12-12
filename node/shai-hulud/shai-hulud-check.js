#!/usr/bin/env node

/**
 * Generic Shai-Hulud 2.0 checker (npm + Yarn).
 *
 * - Automatically detects yarn.lock and/or package-lock.json
 * - Runs the appropriate checker(s) based on what's found
 *
 * Usage:
 *   ./shai-hulud-check.js [folder]
 *   node shai-hulud-check.js [folder]
 *
 * If no folder is provided, uses current working directory.
 */

const fs = require("fs");
const path = require("path");
const { spawn } = require("child_process");

const SCRIPT_DIR = __dirname;
const NPM_CHECKER = path.join(SCRIPT_DIR, "shai-hulud-check-npm.js");
const YARN_CHECKER = path.join(SCRIPT_DIR, "shai-hulud-check-yarn.js");

function checkFileExists(filePath) {
  try {
    return fs.existsSync(filePath);
  } catch {
    return false;
  }
}

function runChecker(checkerScript, targetDir) {
  return new Promise((resolve, reject) => {
    const proc = spawn("node", [checkerScript], {
      cwd: targetDir,
      stdio: "inherit",
      shell: false,
    });

    proc.on("error", (err) => {
      reject(
        new Error(`Failed to run ${path.basename(checkerScript)}: ${err.message}`)
      );
    });

    proc.on("close", (code) => {
      // We resolve with the exit code, not reject on non-zero
      // because the checker scripts themselves set exitCode for CI
      resolve(code || 0);
    });
  });
}

async function main() {
  // Parse target folder from args, default to cwd
  let targetFolder = process.cwd();
  if (process.argv.length > 2) {
    const arg = process.argv[2];
    if (arg === "--help" || arg === "-h") {
      console.log("Usage: shai-hulud-check.js [folder]");
      console.log("");
      console.log(
        "Scans the specified folder (or current directory) for package-lock.json and/or yarn.lock,"
      );
      console.log(
        "then runs the appropriate Shai-Hulud 2.0 security checker(s)."
      );
      return;
    }
    targetFolder = path.resolve(arg);
  }

  // Verify target folder exists
  if (!fs.existsSync(targetFolder)) {
    console.error(`❌ Target folder does not exist: ${targetFolder}`);
    process.exit(1);
  }

  const stats = fs.statSync(targetFolder);
  if (!stats.isDirectory()) {
    console.error(`❌ Target path is not a directory: ${targetFolder}`);
    process.exit(1);
  }

  console.log(`🔍 Shai-Hulud 2.0 Generic Checker`);
  console.log(`📂 Target folder: ${targetFolder}\n`);

  // Check for lockfiles
  const hasYarnLock = checkFileExists(path.join(targetFolder, "yarn.lock"));
  const hasNpmLock = checkFileExists(
    path.join(targetFolder, "package-lock.json")
  );

  if (!hasYarnLock && !hasNpmLock) {
    console.log(
      "⚠️  No yarn.lock or package-lock.json found in the target folder."
    );
    console.log("   Nothing to scan. Exiting.");
    return;
  }

  const checkers = [];

  if (hasNpmLock) {
    console.log("✅ Detected package-lock.json → will run npm checker");
    checkers.push({ name: "npm", script: NPM_CHECKER });
  }

  if (hasYarnLock) {
    console.log("✅ Detected yarn.lock → will run Yarn checker");
    checkers.push({ name: "Yarn", script: YARN_CHECKER });
  }

  console.log("");

  // Verify checker scripts exist
  for (const checker of checkers) {
    if (!checkFileExists(checker.script)) {
      console.error(
        `❌ Checker script not found: ${checker.script}`
      );
      console.error(
        `   Make sure ${path.basename(checker.script)} is in the same directory as this script.`
      );
      process.exit(1);
    }
  }

  let exitCode = 0;

  // Run each checker sequentially
  for (let i = 0; i < checkers.length; i++) {
    const checker = checkers[i];

    if (checkers.length > 1) {
      console.log(`${"=".repeat(60)}`);
      console.log(`Running ${checker.name} checker (${i + 1}/${checkers.length})`);
      console.log(`${"=".repeat(60)}\n`);
    }

    try {
      const code = await runChecker(checker.script, targetFolder);
      if (code !== 0) {
        exitCode = code; // propagate non-zero exit
      }
    } catch (err) {
      console.error(`\n❌ Error running ${checker.name} checker:`, err.message);
      exitCode = 1;
    }

    if (i < checkers.length - 1) {
      console.log("\n");
    }
  }

  if (checkers.length > 1) {
    console.log(`\n${"=".repeat(60)}`);
    console.log("✅ All checks completed");
    console.log(`${"=".repeat(60)}`);
  }

  process.exitCode = exitCode;
}

main().catch((err) => {
  console.error("Unexpected error:", err);
  process.exit(1);
});
