# Shai-Hulud 2.0 Security Checkers

A collection of scripts to detect packages compromised during the [Shai-Hulud 2.0 supply chain attack](https://github.com/gensecaihq/Shai-Hulud-2.0-Detector).

## 🔍 Overview

These scripts check your JavaScript/TypeScript projects against the public database of compromised packages from the Shai-Hulud 2.0 attack. The attack involved hijacking GitHub runners to publish malicious versions of popular npm packages.

## 📦 Scripts

### 1. `shai-hulud-check.js` (Generic/Universal)

**Recommended**: Automatically detects which package manager you're using and runs the appropriate checker(s).

**Features:**
- Auto-detects `package-lock.json` (npm) and/or `yarn.lock` (Yarn)
- Runs appropriate checker(s) based on detected lockfile(s)
- Can be run from anywhere, targeting any folder
- Handles projects with multiple lockfiles (runs both checks)

**Usage:**
```bash
# Check current directory
./shai-hulud-check.js

# Check a specific project folder
./shai-hulud-check.js /path/to/your/project

# Or with node
node shai-hulud-check.js /path/to/your/project
```

---

### 2. `shai-hulud-check-npm.js` (npm specific)

Checks npm projects by parsing `package-lock.json`.

**Usage:**
```bash
# Must be run from the project root (where package-lock.json exists)
cd /path/to/your/npm/project
node /path/to/shai-hulud-check-npm.js

# Or if executable
./shai-hulud-check-npm.js
```

**Supports:**
- npm lockfile v1, v2, and v3 formats
- Detects all installed packages including transitive dependencies

---

### 3. `shai-hulud-check-yarn.js` (Yarn specific)

Checks Yarn projects by parsing `yarn.lock` (Yarn v1 format).

**Usage:**
```bash
# Must be run from the project root (where yarn.lock exists)
cd /path/to/your/yarn/project
node /path/to/shai-hulud-check-yarn.js

# Or if executable
./shai-hulud-check-yarn.js
```

**Supports:**
- Yarn v1 lockfile format
- Handles scoped packages (@scope/package)
- Detects all installed packages including transitive dependencies

---

## 🚀 Quick Start

### Prerequisites
- Node.js 16+ (uses native HTTPS and Promises)
- No external dependencies required

### Installation

1. **Make scripts executable** (Linux/macOS):
   ```bash
   chmod +x shai-hulud-check.js shai-hulud-check-npm.js shai-hulud-check-yarn.js
   ```

2. **Add to PATH** (optional, for global access):
   ```bash
   # Add to ~/.bashrc or ~/.zshrc
   export PATH="$PATH:/path/to/tools"
   ```

3. **Create alias** (optional):
   ```bash
   # Add to ~/.bashrc or ~/.zshrc
   alias shai-check='node /path/to/tools/shai-hulud-check.js'
   ```

### Running Checks

**Option A: Using the generic script (recommended)**
```bash
# From anywhere, check a specific project
shai-hulud-check.js ~/projects/my-app

# Check current directory
cd ~/projects/my-app
shai-hulud-check.js

# Check multiple projects
for dir in ~/projects/*/; do
  echo "Checking $dir..."
  shai-hulud-check.js "$dir"
done
```

**Option B: Using specific checkers**
```bash
# For npm projects
cd ~/projects/npm-project
shai-hulud-check-npm.js

# For Yarn projects
cd ~/projects/yarn-project
shai-hulud-check-yarn.js
```

---

## 📊 Output Examples

### ✅ Clean Project
```
🔍 Shai-Hulud 2.0 Generic Checker
📂 Target folder: /home/user/my-project

✅ Detected package-lock.json → will run npm checker

🔍 Shai-Hulud 2.0 npm scan starting...

📦 Found 847 unique packages in package-lock.json.
🌐 Fetching Shai-Hulud 2.0 compromised packages database...

✅ Loaded compromised package DB (attack: Shai-Hulud 2.0, entries: 156).
   Last updated: 2025-12-10T19:45:00Z

✅ No known Shai-Hulud 2.0–compromised npm packages found
   (based on the current public database from Shai-Hulud-2.0-Detector).
   This does NOT guarantee safety if new packages are compromised later.
```

### ❌ Compromised Packages Found
```
❌ Found 2 potentially compromised package installation(s):

  - @aws-sdk/client-s3@3.699.0  [severity: critical]
    Affected versions: 3.699.0
  - lodash@4.17.21  [severity: high]
    Affected versions: *

🚨 ACTION RECOMMENDED:
  1. Stop using affected packages immediately.
  2. Remove them from package.json and lockfile.
  3. Rotate all credentials and tokens that may have been accessible from this environment.
  4. Review CI/CD logs and GitHub Actions for suspicious runners or workflows.
```

---

## 🔧 How It Works

1. **Data Source**: Fetches the latest compromised packages list from:
   - https://github.com/gensecaihq/Shai-Hulud-2.0-Detector

2. **Lockfile Parsing**:
   - **npm**: Parses `package-lock.json` (supports v1, v2, v3 formats)
   - **Yarn**: Parses `yarn.lock` (Yarn v1 format)

3. **Version Matching**:
   - Supports exact version matches (e.g., `1.2.3`)
   - Supports wildcard versions (`*`)
   - Handles semver ranges (`^`, `~`, `.x`)
   - Conservative approach for complex ranges (treats as potentially affected)

4. **Exit Codes**:
   - `0`: No compromised packages found
   - `1`: Compromised packages detected or error occurred

---

## 🛡️ CI/CD Integration

### GitHub Actions Example
```yaml
name: Shai-Hulud Security Check

on: [push, pull_request]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: '20'
      
      - name: Run Shai-Hulud Check
        run: |
          curl -O https://raw.githubusercontent.com/.../shai-hulud-check.js
          curl -O https://raw.githubusercontent.com/.../shai-hulud-check-npm.js
          curl -O https://raw.githubusercontent.com/.../shai-hulud-check-yarn.js
          chmod +x shai-hulud-check.js
          node shai-hulud-check.js .
```

### GitLab CI Example
```yaml
shai-hulud-check:
  image: node:20
  script:
    - node /path/to/shai-hulud-check.js .
  only:
    - merge_requests
    - main
```

### Pre-commit Hook
```bash
#!/bin/bash
# .git/hooks/pre-commit

echo "Running Shai-Hulud security check..."
if ! node /path/to/shai-hulud-check.js .; then
  echo "❌ Security check failed! Commit aborted."
  exit 1
fi
```

---

## 🔒 Security Recommendations

If compromised packages are detected:

1. **Immediate Actions**:
   - Stop using affected packages immediately
   - Remove them from `package.json`
   - Regenerate lockfiles (`npm install` or `yarn install`)

2. **Credential Rotation**:
   - Rotate all API keys, tokens, and credentials
   - Especially those accessible from:
     - Environment variables
     - CI/CD secrets
     - Configuration files

3. **Investigation**:
   - Review CI/CD logs for suspicious activity
   - Check GitHub Actions workflows and runners
   - Audit recent deployments and builds
   - Review application logs for data exfiltration

4. **Monitoring**:
   - Run these checks regularly (daily in CI/CD)
   - Monitor the Shai-Hulud detector repo for updates
   - Keep an eye on security advisories

---

## 📝 Notes

- **Database Updates**: The compromised packages database is maintained by the community. Check regularly for updates.
- **False Positives**: Possible but unlikely. The database is curated from verified compromised packages.
- **False Negatives**: Possible if new packages are compromised after the database's last update.
- **Version Matching**: Conservative approach - if uncertain about a version range, it's flagged as potentially affected.
- **Performance**: Network-dependent (fetches DB from GitHub). Scripts cache nothing to ensure fresh data.

---

## 🐛 Troubleshooting

### Error: "No package-lock.json found"
- Make sure you're in the project root
- Or use the generic script with the folder path: `shai-hulud-check.js /path/to/project`

### Error: "HTTP 404 when fetching"
- The compromised packages database may have moved
- Check https://github.com/gensecaihq/Shai-Hulud-2.0-Detector for updates

### Error: "Failed to parse lockfile"
- Lockfile may be corrupted
- Try regenerating: `rm package-lock.json && npm install`

### Script doesn't run
- Check Node.js version: `node --version` (needs 16+)
- Make script executable: `chmod +x shai-hulud-check.js`

---

## 📚 Resources

- **Shai-Hulud 2.0 Detector**: https://github.com/gensecaihq/Shai-Hulud-2.0-Detector
- **Attack Analysis**: Check the repository above for detailed attack information
- **npm Advisory Database**: https://www.npmjs.com/advisories
- **Yarn Security**: https://yarnpkg.com/features/security

---

## 📄 License

These scripts are provided as-is for security scanning purposes. Feel free to modify and distribute.

---

## 🤝 Contributing

Found a bug or want to improve the scripts? Contributions are welcome!

1. Improve version matching logic
2. Add support for pnpm, bun, or other package managers
3. Optimize lockfile parsing
4. Add JSON output format for tooling integration

---

**Stay safe! 🛡️**
