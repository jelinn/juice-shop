---
name: vuln-remediate
description: Fix one triaged vulnerability end to end. Hands the finding to the vuln-fixer droid, then independently verifies the branch, tests, and re-scan before reporting the PR. Use when the user asks to fix or remediate a specific finding ID.
---

# Remediate one finding

The user gives a finding ID, such as `VK-818b572f` or `LLM-basket-idor`.

1. **Load the finding** from `.vuln-kit/triage.json`. If it's missing, run the `vuln-hunt` skill first. Refuse to proceed for verdicts other than `true-positive`, and explain why. For `fixType: dependency-major`, ask the user to confirm the breaking-change risk first.
2. **Check the target repo.** Run `.factory/skills/vuln-remediate/scripts/gh-lite.sh repo`. Tell the user which repository the PR will target. It must be this fork, never the upstream parent. (Use `gh-lite.sh` instead of `gh`: the `gh` CLI can't verify TLS inside the macOS sandbox.)
3. **Delegate** to the `vuln-fixer` droid with the repository path, the finding ID, and the full triage entry.
4. **Verify independently.** Don't take the fixer's report on trust:
   - `git log --oneline <default-branch>..vuln-fix/<id>` shows signed-off commits only on that branch.
   - `git diff <default-branch>...vuln-fix/<id> --stat` touches only expected files.
   - Re-run the regression test the fixer named, and confirm it passes.
   - For scanner findings, re-run `.factory/skills/vuln-scan/scripts/scan.sh --tools <tool> --out .vuln-kit/verify` and confirm the ID is gone.
   - `.factory/skills/vuln-remediate/scripts/gh-lite.sh view <number>` shows `base_repo` is this fork and `base` is its default branch.
5. **Report.** Give the PR link, the evidence from step 4, the changed challenge tests, and anything that did not verify. State plainly that a person must review and merge.
