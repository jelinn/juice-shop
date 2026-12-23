---
name: vuln-scan
description: Run the workshop's scanners (Semgrep, Trivy, gitleaks, OSV-Scanner) against the current repository and produce normalized findings.json, findings.sarif, and summary.md under .vuln-kit/scan. Use when the user asks to scan for vulnerabilities, secrets, or vulnerable dependencies.
---

# Vulnerability scan

1. From the repository root, run this command exactly as written, as its own command:

   ```bash
   .factory/skills/vuln-scan/scripts/scan.sh --out .vuln-kit/scan
   ```

   Don't add redirects, pipes, `cd`, or `&&` chains. Its output is already short (one line per scanner), and the project's `allow` rule only matches the bare command.

   - It uses Docker images by default and installed binaries when Docker isn't available (`--mode native`).
   - Limit tools with `--tools semgrep,gitleaks`. A full run takes about 30 to 60 seconds on Juice Shop.
   - Exit code 3 means at least one scanner failed; its log is in `.vuln-kit/scan/raw/<tool>.log`. Report which one, and continue with the others' results.
2. Read `.vuln-kit/scan/summary.md` and show the user the severity table, the category by code-area table, and the top application findings.
3. Point out that most secret and IaC hits are in test, fixture, or infrastructure paths, and that triage (the `vuln-hunt` skill) decides what matters.
4. Never print secret values. gitleaks output is already redacted; keep it that way.

`findings.json` uses schema `vuln-kit/findings@1`. Each finding has a stable `id` (`VK-xxxxxxxx`), `category` (`sast`, `sca`, `secret`, `iac`), `severity`, `file`, `line`, `pathClass` (`app`, `test`, `fixture`, `infra`), and for dependencies `package`, `installedVersion`, and `fixedVersion`.
