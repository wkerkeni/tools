#!/usr/bin/env node

/**
 * Simple Shai-Hulud 2.0 checker for npm (package-lock.json).
 *
 * - Uses the public compromised packages DB from:
 *   https://github.com/gensecaihq/Shai-Hulud-2.0-Detector
 * - Compares it against your package-lock.json (npm).
 *
 * Requirements:
 *   - Node.js 16+ (uses https + Promises)
 */

const fs = require("fs");
const path = require("path");
const https = require("https");

const LOCKFILE_NAME = "package-lock.json";
const DB_URL =
  "https://raw.githubusercontent.com/gensecaihq/Shai-Hulud-2.0-Detector/main/compromised-packages.json";

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    https
      .get(url, (res) => {
        if (res.statusCode !== 200) {
          reject(
            new Error(`HTTP ${res.statusCode} when fetching ${url}`)
          );
          res.resume();
          return;
        }

        let data = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          try {
            resolve(JSON.parse(data));
          } catch (err) {
            reject(
              new Error(
                `Failed to parse JSON from ${url}: ${err.message}`
              )
            );
          }
        });
      })
      .on("error", reject);
  });
}

function loadLockfile() {
  const lockPath = path.join(process.cwd(), LOCKFILE_NAME);
  if (!fs.existsSync(lockPath)) {
    console.error(
      `❌ No ${LOCKFILE_NAME} found in current directory.\n` +
        `   Run this script from your project root where ${LOCKFILE_NAME} is located.`
    );
    process.exit(1);
  }

  try {
    const raw = fs.readFileSync(lockPath, "utf8");
    return JSON.parse(raw);
  } catch (err) {
    console.error(`❌ Failed to read/parse ${LOCKFILE_NAME}:`, err.message);
    process.exit(1);
  }
}

/**
 * Collect installed packages from npm lockfile (v1, v2, v3).
 * Returns Map<name, Set<version>>
 */
function collectInstalledPackages(lock) {
  const result = new Map();

  function add(name, version) {
    if (!name || !version) return;
    if (!result.has(name)) result.set(name, new Set());
    result.get(name).add(version);
  }

  // Legacy style: top-level "dependencies" tree
  function walkDeps(deps) {
    if (!deps) return;
    for (const [name, info] of Object.entries(deps)) {
      if (!info) continue;
      if (info.version) add(name, info.version);
      if (info.dependencies) walkDeps(info.dependencies);
    }
  }

  // Newer npm (7+) style: "packages" keyed by path
  if (lock.packages && typeof lock.packages === "object") {
    for (const [, pkg] of Object.entries(lock.packages)) {
      if (!pkg || typeof pkg !== "object") continue;
      const { name, version } = pkg;
      if (name && version) add(name, version);
    }
  }

  if (lock.dependencies) {
    walkDeps(lock.dependencies);
  }

  return result;
}

/**
 * Very small helper to check if an installed version is in the affected range.
 *
 * The Shai-Hulud DB today mostly uses:
 *   - "*" (all versions)
 *   - exact versions (e.g. "1.2.3")
 *
 * For safety, if we see an unknown/complex range (">=", "<", etc.),
 * we treat it as "possibly affected".
 */
function isVersionAffected(installedVersion, affectedVersions) {
  if (!Array.isArray(affectedVersions) || affectedVersions.length === 0) {
    return false;
  }

  return affectedVersions.some((range) => {
    if (range === "*" || range === "x" || range === "X") {
      return true;
    }

    // Exact match
    if (/^[0-9]+\.[0-9]+\.[0-9]+(-.+)?$/.test(range)) {
      return installedVersion === range;
    }

    // Shallow handling of ^ / ~ / .x patterns (best-effort)
    if (/^[~^]/.test(range)) {
      const base = range.slice(1).replace(/\.x$/i, "");
      return installedVersion.startsWith(base);
    }

    // Any more complex semver (>=, <=, etc.) → be conservative
    if (/[<>]=?/.test(range)) {
      return true;
    }

    // Fallback: assume no match
    return false;
  });
}

async function main() {
  console.log("🔍 Shai-Hulud 2.0 npm scan starting...\n");

  const lock = loadLockfile();
  const installed = collectInstalledPackages(lock);

  console.log(
    `📦 Found ${installed.size} unique packages in ${LOCKFILE_NAME}.`
  );
  console.log("🌐 Fetching Shai-Hulud 2.0 compromised packages database...\n");

  let db;
  try {
    db = await fetchJson(DB_URL);
  } catch (err) {
    console.error("❌ Failed to fetch compromised packages database:");
    console.error("   " + err.message);
    process.exit(1);
  }

  const packages = Array.isArray(db.packages) ? db.packages : [];
  console.log(
    `✅ Loaded compromised package DB (attack: ${
      db.attackInfo?.name || "unknown"
    }, entries: ${packages.length}).`
  );
  if (db.lastUpdated) {
    console.log(`   Last updated: ${db.lastUpdated}`);
  }
  console.log("");

  // Build lookup map: name -> entry
  const compromisedMap = new Map();
  for (const entry of packages) {
    if (!entry || !entry.name) continue;
    compromisedMap.set(entry.name, entry);
  }

  const hits = [];

  for (const [name, versions] of installed.entries()) {
    const entry = compromisedMap.get(name);
    if (!entry) continue;

    for (const v of versions) {
      if (isVersionAffected(v, entry.affectedVersions)) {
        hits.push({
          name,
          version: v,
          severity: entry.severity || "unknown",
          info: entry,
        });
      }
    }
  }

  if (hits.length === 0) {
    console.log("\n✅ No known Shai-Hulud 2.0–compromised npm packages found");
    console.log(
      "   (based on the current public database from Shai-Hulud-2.0-Detector)."
    );
    console.log(
      "   This does NOT guarantee safety if new packages are compromised later."
    );
    return;
  }

  console.log(
    `\n❌ Found ${hits.length} potentially compromised package installation(s):\n`
  );

  for (const hit of hits) {
    console.log(
      `  - ${hit.name}@${hit.version}  [severity: ${hit.severity}]`
    );
    if (Array.isArray(hit.info.affectedVersions)) {
      console.log(
        `    Affected versions: ${hit.info.affectedVersions.join(", ")}`
      );
    }
  }

  console.log(
    "\n🚨 ACTION RECOMMENDED:\n" +
      "  1. Stop using affected packages immediately.\n" +
      "  2. Remove them from package.json and lockfile.\n" +
      "  3. Rotate all credentials and tokens that may have been accessible from this environment.\n" +
      "  4. Review CI/CD logs and GitHub Actions for suspicious runners or workflows."
  );

  process.exitCode = 1; // non-zero exit for CI
}

main().catch((err) => {
  console.error("Unexpected error:", err);
  process.exit(1);
});
