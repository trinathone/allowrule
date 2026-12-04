# allowrule

You clicked "Yes, and don't ask again" on a command that had a password in
it. Claude Code saved the whole command, password included, into
`.claude/settings.local.json`. That file was never meant to leave your
machine. But the only thing keeping it out of git is a line in your personal
global gitignore, which does not travel with the repo, does not cover copies,
and does nothing once the file is already tracked. The secret rides into
public GitHub inside a file nobody thinks to scan, because it looks like
boring config.

## The receipts

- **Nov 5, 2026, Apiiro.** 104,185 public copies of
  `.claude/settings.local.json` on GitHub. 1,122 of them (1.1%) held a real
  secret: 1,379 distinct secrets, including 379 database passwords, 122
  Supabase service-role keys, 103 Supabase account tokens, 43 SSH logins,
  42 GitHub, GitLab or npm tokens, 23 AWS keys, and 6 private keys. Counting
  git history, shared settings files, and saved transcripts: 2,539 distinct
  secrets across 1,994 repositories. In half the repos with secrets, the
  secret had sat on the default branch for at least 217 days. In 539 repos,
  the commit that changed the file listed Claude as co-author.
- **The scanners miss one in five.** Apiiro ran gitleaks and TruffleHog over
  the 1,122 files. Gitleaks flagged 564, TruffleHog 643, and 215 files
  (19.2%) slipped past both, because the secret sits mid-command inside a
  JSON string, not in a shape the generic rules match.
- **Nov 7, 2026.** Boris Cherny, head of Claude Code, replied on Hacker
  News: "Historically Claude Code has not done secret scrubbing (there are
  many good tools for that), but we are looking into what we can do to
  prevent this." No fix was announced at the time.
- **Nov 23, 2026, still unfixed.** Computingforgeeks reproduced the leak on
  Claude Code 2.1.319: the approval writes the token into the file with
  nothing sanitized on the way in, and the TUI redacts the token in its
  preview while the file does not. PatchLabs tested Nov 14, 2026: same
  behaviour, no fix.
- **Nov 23, 2026, new numbers from Check Point.** The file turned up in 428
  of about 46,500 npm packages monitored, with credentials in 33 of them.
  npm 11.19 ships the file unless package.json has a `files` list or an
  ignore file names it. The shared `.claude/settings.json` has the same
  problem in its `env` block: Apiiro found secrets in 298 of 76,011 public
  copies.
- **Dec 3, 2026 update: a partial fix, and why this tool still matters.**
  Claude Code 2.1.323 (Nov 12, 2026) no longer saves a new approval that
  looks like it holds a secret. That only covers new approvals. The rules
  saved before it are still on disk, a developer on an older version still
  gets the old behaviour, and Claude Code is one of several assistants that
  keep such a list. The 104,185 public copies and their history did not
  disappear. This tool is the cleanup for the rules that are already there.

## What allowrule does

Scanners detect. Guides tell you to fix it by hand. allowrule does the fix.

- `scan` parses the settings JSON structurally and finds credentials inside
  allow-rule command strings, where the secret is glued to a host, a flag,
  or a URL inside one JSON value: `KEY=secret` assignments, `password=` and
  `token=` flags, secrets in URLs (`postgres://user:pass@host`), known
  provider-key shapes (`ghp_`, `sk-`, `AKIA`, `xoxb-`, `sbp_`, `npm_`),
  bearer tokens, and secrets in the shared `settings.json` `env` block. It
  also reports, per file, whether the file is tracked by git, whether a
  repo `.gitignore` covers it, or whether it is only covered by global
  excludes (which do not travel with the repo).
- `rewrite` replaces each literal secret in the allow rules with a
  `${VAR}` placeholder (`PGPASSWORD`, `GITHUB_TOKEN`,
  `SUPABASE_SERVICE_ROLE_KEY`, numbered on collision), so the approval keeps
  working without the secret. It keeps a backup of the original file, prints
  a before/after diff with secrets masked, and prints the export lines for
  you to fill in and source. It never writes a secret value anywhere, and it
  never prints one either.
- `history` audits `git log --all` for the settings files: every commit that
  touched them, and whether a secret value from the file appears in any
  revision. If it does, the tool says ROTATE FIRST, then untrack. It never
  offers to rewrite history.
- `hook` prints (or installs with `--install`) a pre-commit hook that blocks
  a commit when `scan` finds anything.

No network. No LLM. Python standard library only. It never modifies a
credential file except the settings file you point it at, and it never
rewrites git history.

## Demo

All output below is from a live run against the fixture in
`tests/fixtures/leaky-settings.local.json` (fake secrets only). The demo
copies it into a scratch project, scans, rewrites, and rescans.

```
$ mkdir -p demo-proj/.claude
$ cp tests/fixtures/leaky-settings.local.json demo-proj/.claude/settings.local.json
$ python3 allowrule.py scan demo-proj
demo-proj/.claude/settings.local.json [rule 0] (allow) env_assignment: Bash(PGPASSWORD=**** psql -h db.example.com -U app -d orders)
demo-proj/.claude/settings.local.json [rule 1] (allow) bearer_token: Bash(curl -H 'Authorization: Bearer ****' https://api.github.com/user/repos)
demo-proj/.claude/settings.local.json [rule 2] (allow) url_password: Bash(psql postgres://app:****@db.example.com:5432/orders)
demo-proj/.claude/settings.local.json [rule 4] (allow) env_assignment: Bash(AWS_SECRET_ACCESS_KEY=**** aws s3 ls)
demo-proj/.claude/settings.local.json [env] (env:DEMO_SERVICE_TOKEN) openai_key: **** in env env:DEMO_SERVICE_TOKEN
demo-proj/.claude/settings.local.json: tracked=no, ignored=no, repo .gitignore covers it=no
5 finding(s) in 1 file(s).
```

Five findings, and the file is tracked by nothing and ignored by nothing.
Rewrite it:

```
$ python3 allowrule.py rewrite demo-proj/.claude/settings.local.json
  - Bash(PGPASSWORD=**** psql -h db.example.com -U app -d orders)
  + Bash(PGPASSWORD=${PGPASSWORD} psql -h db.example.com -U app -d orders)
  - Bash(curl -H 'Authorization: Bearer ****' https://api.github.com/user/repos)
  + Bash(curl -H 'Authorization: Bearer ${API_TOKEN}' https://api.github.com/user/repos)
  - Bash(psql postgres://app:****@db.example.com:5432/orders)
  + Bash(psql postgres://app:${PGPASSWORD_2}@db.example.com:5432/orders)
  - Bash(AWS_SECRET_ACCESS_KEY=**** aws s3 ls)
  + Bash(AWS_SECRET_ACCESS_KEY=${AWS_SECRET_ACCESS_KEY} aws s3 ls)
  - ****
  + ${OPENAI_API_KEY}
demo-proj/.claude/settings.local.json: 5 rule(s) rewritten, backup: demo-proj/.claude/settings.local.json.bak
export API_TOKEN=  # fill in before sourcing
export AWS_SECRET_ACCESS_KEY=  # fill in before sourcing
export OPENAI_API_KEY=  # fill in before sourcing
export PGPASSWORD=  # fill in before sourcing
export PGPASSWORD_2=  # fill in before sourcing
Rewrite complete. Fill in the export lines above, source them, then re-run your agent. Rotate any secret that was ever committed before trusting the rewrite.
```

Same commands, same wildcards, no secret left in the file. Rescan to
confirm:

```
$ python3 allowrule.py scan demo-proj
demo-proj/.claude/settings.local.json: tracked=no, ignored=no, repo .gitignore covers it=no
Clean: no secrets found in 1 file(s).
```

The history audit, on a repo where the file was committed with a secret in
it:

```
$ python3 allowrule.py history demo-proj/.claude/settings.local.json
demo-proj/.claude/settings.local.json: 0 commit(s) touched this file.
Tracked: no. Ignored: no (source: none).
Repo .gitignore covers it: no.
No secret value from this file was found in git history.
```

(The scratch project has no commits. On a repo where the file was committed,
`history` lists the touching commits and, when a secret value appears in any
revision, prints ROTATE FIRST.)

## Install

Python 3.9 or newer. No dependencies, no install step.

```
git clone https://github.com/trinathone/allowrule
cd allowrule
python3 allowrule.py scan .
```

## Usage

```
python3 allowrule.py scan [path]       # settings file or directory, default: current directory
python3 allowrule.py scan --json .     # machine-readable output, fingerprints instead of values
python3 allowrule.py scan --quiet .    # summary line only
python3 allowrule.py rewrite [path]    # rewrite secrets to ${VAR}, keep a .bak backup
python3 allowrule.py rewrite --dry-run [path]   # preview the diff, write nothing
python3 allowrule.py rewrite --force [path]     # overwrite an existing backup
python3 allowrule.py history [path]    # git log audit for the settings file
python3 allowrule.py hook              # print a pre-commit hook script
python3 allowrule.py hook --install    # write it to .git/hooks/pre-commit
```

Exit codes: `scan` returns 0 clean, 1 findings, 2 usage error. `history`
returns 1 when a secret value appears in git history. `rewrite` returns 0
on success, 2 on error.

`scan` looks for `.claude/settings.local.json` and `.claude/settings.json`,
plus `.cursor`, `.codex`, and `.gemini` equivalents where they use the same
JSON allow-rule shape.

## How this differs from agent-secret-scrubber

The scrubber (my earlier build) finds secrets in any file and scrubs them
from text. allowrule understands one file format deeply: it parses the
settings JSON, finds secrets glued inside allow-rule command strings that
generic scanners miss one time in five, and rewrites the rule so the
approval still works with the secret replaced by an environment variable
reference. It also audits the file's git history and checks whether the
repo `.gitignore` actually covers it. Scrubber detects and cleans text.
allowrule repairs the approval and tells you whether the secret already
escaped into history.

## Honest limits

- Detection is shape-based, not proof a value is live. A flagged value is a
  string that looks like a credential in a place credentials should not be.
  A clean scan is not proof no secret exists, only that none matched the
  known shapes.
- Rewrite cannot clean history that was already pushed. If `history` says a
  secret was ever committed, rotate the credential first. Removing the file
  in a new commit leaves the secret in earlier revisions, forks, and clones.
- The backup (`settings.local.json.bak`) still holds the original secrets.
  Delete it once you have verified the rewrite, or keep it somewhere safe
  and out of git.
- A global git excludes line does not travel with the repo. Add
  `.claude/settings.local.json` to the repo `.gitignore` itself, so every
  machine and CI runner inherits the rule.
- The 2.1.323 change stops new secret-looking approvals from being saved.
  It does nothing for the rules already on your disk. Run `scan` once and
  see what is there.

## Tests

33 tests, all passing:

```
$ python3 -m unittest discover -s tests -v
...
Ran 33 tests in 1.2s

OK
```

The tests plant only obvious fake secrets, cover scan, rewrite (including
idempotence, dry-run, and backup refusal), the history audit on a real
fixture git repo, the hook, and the CLI exit codes 0, 1, and 2.
