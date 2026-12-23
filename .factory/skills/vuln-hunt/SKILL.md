---
name: vuln-hunt
description: Full detect-and-triage pass. Runs the vuln-scan skill, hands the results to the read-only vuln-hunter droid for exploitability triage and logic-flaw hunting, then saves .vuln-kit/triage.json and presents a prioritized list. Use when the user asks to find, triage, or prioritize vulnerabilities.
---

# Vulnerability hunt

1. **Scan.** If `.vuln-kit/scan/findings.json` is missing or older than the current commit, follow the `vuln-scan` skill first.
2. **Triage.** Delegate to the `vuln-hunter` droid with the repository path and `.vuln-kit/scan/findings.json`. Ask it to triage critical and high application findings and to hunt for broken access control on routes that take object IDs.
3. **Check its work.** For the top three findings, open the cited file and line yourself and confirm the evidence matches the code. Drop or correct anything that doesn't hold up, and say what you changed.
4. **Save.** Write the final JSON (schema `vuln-kit/triage@1`) to `.vuln-kit/triage.json`. `.vuln-kit/` is git-ignored, so it never gets committed.
5. **Present.** Show a table with ID, priority, verdict, fix type, source (`scanner` or `llm`), and location. Then highlight:
   - the noise that was set aside, with counts,
   - any `llm` findings that no scanner reported,
   - any `needs-human` items and the decision needed.
6. Suggest the next step: `/vuln-remediate <ID>` for a `true-positive` with `fixType` `code` or `dependency-patch`.
