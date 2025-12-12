#!/usr/bin/env node

/**
 * Shai-Hulud 2.0 checker for Yarn (yarn.lock).
 *
 * - Uses the public compromised packages DB from:
 *   https://github.com/gensecaihq/Shai-Hulud-2.0-Detector
 * - Parses yarn.lock (Yarn v1 style) and compares installed versions.
 *
 * Requirements:
 *   - Node.js 16+
 */

const fs = require("fs");
const path = require("path");
const https = require("https");

const LOCKFILE_NAME = "yarn.lock";
const DB_URL =
  "https://raw.githubusercontent.com/gensecaihq/Shai-Hulud-2.0-Detector/main/compromised-packages.json";

function fetchJson(url) {
  return new Promise((resolve, reject) => {
    https
      .get(url, (res) => {
        if (res.statusCode !== 200) {
          reject(new Error(`HTTP ${res.statusCode} when fetching ${url}`));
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

function loadLockfileRaw() {
  const lockPath = path.join(process.cwd(), LOCKFILE_NAME);
  if (!fs.existsSync(lockPath)) {
    console.error(
      `❌ No ${LOCKFILE_NAME} found in current directory.\n` +
        `   Run this script from your project root where ${LOCKFILE_NAME} is located.`
    );
    process.exit(1);
  }

  try {
    return fs.readFileSync(lockPath, "utf8");
  } catch (err) {
    console.error(`❌ Failed to read ${LOCKFILE_NAME}:`, err.message);
    process.exit(1);
  }
}

/**
 * Very small Yarn v1 lockfile parser (best-effort).
 *
 * Produces Map<name, Set<version>>
 *
 * Example entry:
 *   "lodash@^4.17.21":
 *     version "4.17.21"
 *     resolved "https://..."
 *     integrity sha512-...
 */
function parseYarnLock(raw) {
  const lines = raw.split(/\r?\n/);

  const result = new Map();

  let currentKeys = []; // e.g. ["lodash@^4.17.21", "lodash@~4.17.20"]
  let currentVersion = null;

  const flush = () => {
    if (!currentKeys.length || !currentVersion) return;
    // Extract package names from keys like "lodash@^4.17.21", "@scope/pkg@^1.2.3"
    for (const key of currentKeys) {
      const trimmed = key.trim().replace(/^"|"$/g, ""); // remove quotes
      if (!trimmed) continue;

      // Yarn keys may contain multiple comma-separated patterns:
      // "lodash@^4.17.21", "lodash@~4.17.20":
      const subKeys = trimmed.split(/,\s*/);
      for (const sk of subKeys) {
        // Handle scoped packages: "@scope/name@versionRange"
        // We want the part before the last "@".
        let name;
        if (sk.startsWith("@")) {
          const idx = sk.indexOf("@", 1); // find second "@"
          if (idx === -1) {
            name = sk; // weird, but fallback
          } else {
            name = sk.slice(0, idx);
          }
        } else {
          const idx = sk.indexOf("@");
          if (idx === -1) {
            name = sk;
          } else {
            name = sk.slice(0, idx);
          }
        }

        if (!name) continue;
        if (!result.has(name)) result.set(name, new Set());
        result.get(name).add(currentVersion);
      }
    }
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // New entry header
    if (/^[^\s].*:$/.test(line)) {
      // Flush previous block
      flush();
      currentKeys = [];
      currentVersion = null;

      currentKeys.push(line.replace(/:$/, ""));
      continue;
    }

    // Indented properties of current block
    const m = line.match(/^\s+version\s+"([^"]+)"/);
    if (m) {
      currentVersion = m[1];
      continue;
    }
  }

  // Flush last entry
  flush();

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
  console.log("🔍 Shai-Hulud 2.0 Yarn scan starting...\n");

  const rawLock = loadLockfileRaw();
  const installed = parseYarnLock(rawLock);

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
    console.log("\n✅ No known Shai-Hulud 2.0–compromised packages found");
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
      "  2. Remove them from dependencies and regenerate yarn.lock.\n" +
      "  3. Rotate all credentials and tokens that may have been accessible from this environment.\n" +
      "  4. Review CI/CD logs and GitHub Actions for suspicious runners or workflows."
  );

  process.exitCode = 1; // non-zero exit for CI
}

main().catch((err) => {
  console.error("Unexpected error:", err);
  process.exit(1);
});
