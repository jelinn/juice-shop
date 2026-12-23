## Security fix: <finding title>

**Finding:** `<finding-id>` (<source: scanner tool or llm>) · **Priority:** <P0-P3> · **Type:** <fixType>
**Location:** `<file>:<line>`

### What was wrong
<One or two sentences: the root cause and how an attacker could reach it.>

### What changed
<Bullet list of the code or dependency changes.>

### Evidence
- Regression test: `<test name>` failed before the fix and passes after it.
- Tests run: `<command>`: <pass>/<total> passing.
- Re-scan: `<tool>` no longer reports `<finding-id>` (or: no scanner covers this class; the regression test is the evidence).

### Changed challenge tests
<List tests that asserted the exploit worked and now assert it fails, or "None".>

### Risk and rollback
<Breaking-change risk, and how to revert (revert this PR).>

### Follow-ups
<For example: rotate the exposed credential, or related findings left open.>

---
Opened by the `vuln-fixer` droid. A person must review and merge this PR.
