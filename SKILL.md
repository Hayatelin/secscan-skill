---
name: secscan
description: >-
  Run a fast, dependency-free security pre-flight on code before committing,
  before opening a pull request, or whenever the user asks to "check this for
  security issues / secrets / vulnerabilities". Flags hardcoded secrets,
  eval/exec, shell=True, SQL injection, unsafe deserialization and weak crypto.
  Use it on code you (the agent) just wrote or modified.
---

# secscan — security pre-flight skill

## When to use this skill
Invoke it proactively right before you finish a task that wrote or changed code:
- before `git commit` / opening a PR,
- after generating code that touches auth, shell, SQL, file IO, or networking,
- whenever the user says "is this safe?", "check for secrets", "security review".

## How to run it
The scanner is a single standard-library Python file — no install needed.

```bash
python secscan.py <path>                 # scan a file or directory
python secscan.py . --min-severity high  # only the serious stuff (good for CI)
python secscan.py src --json             # machine-readable output
```

Exit code is non-zero when issues are found, so it gates a commit cleanly.

## How to interpret results
Each finding has a severity (🔴 high / 🟠 medium / 🟡 low), a rule id, and the
offending line. Priority:
1. **high** — fix before shipping (secrets, eval/exec, shell=True, SQL f-strings).
2. **medium** — fix or justify (hardcoded credentials, pickle, yaml.load).
3. **low** — note and improve when reasonable (md5/sha1, `random` for secrets, http://).

## How to fix the common ones
- **Hardcoded secret** → read from environment (`os.environ[...]`) or a secrets manager; rotate the leaked value.
- **eval/exec** → replace with explicit parsing (`json.loads`, `ast.literal_eval`).
- **shell=True / os.system** → pass an argument list and `shell=False`.
- **SQL f-string/concat** → use parameterized queries (`execute(sql, params)`).
- **pickle/yaml.load** → `json` / `yaml.safe_load`.
- **md5/sha1 for passwords** → a slow KDF (bcrypt/argon2); for tokens use `secrets`.

To silence an intentional, reviewed line, add `# secscan:ignore` to it.

## Report back to the user
Summarize: how many high/medium/low, the riskiest file, and the concrete fixes
you applied. Never paste a real secret value back to the user — reference the
file and line instead.
