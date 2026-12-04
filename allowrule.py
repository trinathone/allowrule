"""allowrule: keep secrets out of agent allow-rule files.

Coding agents save the commands you approve as allow rules in settings files.
Those rules often contain pasted tokens, passwords and keys. allowrule scans
those files, finds the secrets, and rewrites each one into an environment
variable reference such as ${GITHUB_TOKEN}. It never prints a secret value;
all output is masked.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

VERSION = "0.1.0"

# Settings files, relative to a project root. Only the .claude ones are
# well known; the others are best effort and use the same JSON shape.
SETTINGS_FILENAMES = [
    ".claude/settings.local.json",
    ".claude/settings.json",
    ".cursor/settings.json",
    ".codex/settings.json",
    ".gemini/settings.json",
]

PROVIDER_PATTERNS = [
    ("github_token", re.compile(r"ghp_[A-Za-z0-9]{20,}"), "GITHUB_TOKEN"),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}"), "GITHUB_TOKEN"),
    ("openai_key", re.compile(r"sk-proj-[A-Za-z0-9_-]{20,}"), "OPENAI_API_KEY"),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9]{20,}"), "OPENAI_API_KEY"),
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}"), "ANTHROPIC_API_KEY"),
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}"), "AWS_ACCESS_KEY_ID"),
    ("slack_token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"), "SLACK_BOT_TOKEN"),
    ("supabase_key", re.compile(r"sbp_[A-Za-z0-9]{20,}"), "SUPABASE_SERVICE_ROLE_KEY"),
    ("npm_token", re.compile(r"npm_[A-Za-z0-9]{20,}"), "NPM_TOKEN"),
    (
        "private_key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "PRIVATE_KEY",
    ),
]

SENSITIVE_NAME_RE = re.compile(
    r"(passw(or)?d|passwd|token|secret|api[_-]?key|credential)", re.IGNORECASE
)
KEY_VALUE_RE = re.compile(r"(?<!-)\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\"']?)([^\s\"';&|)]+)\2")
FLAG_VALUE_RE = re.compile(
    r"(?:--password|--passwd|--token|--api-key|--secret)(?:=|\s+)([\"']?)([^\s\"';&|)]+)\1"
)
BEARER_RE = re.compile(r"Bearer\s+([A-Za-z0-9._\-~+/=]{20,})")
URL_CREDS_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]*)://([^:/\s]+):([^@\s]+)@")
VAR_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")

_PLACEHOLDER_SPAN_RE = re.compile(r"\$\{[^}]*\}")

_FLAG_HINTS = [
    ("--password", "PASSWORD"),
    ("--passwd", "PASSWORD"),
    ("--token", "TOKEN"),
    ("--api-key", "API_KEY"),
    ("--secret", "SECRET_VALUE"),
]


def mask_text(text, spans):
    """Return text with every (start, end) span replaced by "****"."""
    out = []
    pos = 0
    for start, end in spans:
        if start < pos:
            continue
        out.append(text[pos:start])
        out.append("****")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _is_placeholder(text, start, end):
    """True when the span sits inside a ${...} reference."""
    if start >= 2 and text[start - 1] == "{" and text[start - 2] == "$":
        return True
    for m in _PLACEHOLDER_SPAN_RE.finditer(text):
        if start >= m.start() and end <= m.end():
            return True
    return False


def _digits_only_short(value):
    return value.isdigit() and len(value) < 8


def _make(kind, var_hint, start, end, text, context):
    return {
        "kind": kind,
        "var_hint": var_hint,
        "start": start,
        "end": end,
        "value": text[start:end],
        "context": context,
    }


def _matches_provider(value):
    for _kind, regex, _hint in PROVIDER_PATTERNS:
        if regex.search(value):
            return True
    return False


def _dedupe(findings):
    """Keep earliest start, longest on ties; drop anything overlapping a kept one."""
    ordered = sorted(findings, key=lambda f: (f["start"], -(f["end"] - f["start"])))
    kept = []
    last_end = -1
    for f in ordered:
        if f["start"] < last_end:
            continue
        kept.append(f)
        last_end = f["end"]
    return kept


def find_secrets_in_text(text, context=""):
    """Scan one string and return a list of finding dicts (values in memory only)."""
    if not isinstance(text, str) or not text:
        return []

    url_findings = []
    other = []

    # a. URL credentials
    for m in URL_CREDS_RE.finditer(text):
        start, end = m.start(3), m.end(3)
        value = m.group(3)
        if value.startswith("$") or _is_placeholder(text, start, end):
            continue
        if _digits_only_short(value):
            continue
        scheme = m.group(1).lower()
        hint = "PGPASSWORD" if scheme in ("postgres", "postgresql") else "PASSWORD"
        url_findings.append(_make("url_password", hint, start, end, text, context))

    # b. Bearer tokens
    for m in BEARER_RE.finditer(text):
        start, end = m.start(1), m.end(1)
        if _is_placeholder(text, start, end) or _digits_only_short(m.group(1)):
            continue
        other.append(_make("bearer_token", "API_TOKEN", start, end, text, context))

    # c. Provider patterns
    for kind, regex, hint in PROVIDER_PATTERNS:
        for m in regex.finditer(text):
            if _is_placeholder(text, m.start(), m.end()):
                continue
            if _digits_only_short(m.group(0)):
                continue
            other.append(_make(kind, hint, m.start(), m.end(), text, context))

    # d. KEY=secret assignments
    for m in KEY_VALUE_RE.finditer(text):
        key, value = m.group(1), m.group(3)
        start, end = m.start(3), m.end(3)
        if value.startswith("$") or value == "****" or len(value) < 4:
            continue
        if _digits_only_short(value):
            continue
        if not (SENSITIVE_NAME_RE.search(key) or _matches_provider(value)):
            continue
        if _is_placeholder(text, start, end):
            continue
        upper = key.upper()
        hint = upper if VAR_NAME_RE.match(upper) and len(upper) >= 3 else "SECRET_VALUE"
        other.append(_make("env_assignment", hint, start, end, text, context))

    # e. Flag values
    for m in FLAG_VALUE_RE.finditer(text):
        value = m.group(2)
        start, end = m.start(2), m.end(2)
        if len(value) < 4 or value.startswith("$"):
            continue
        if _digits_only_short(value) or _is_placeholder(text, start, end):
            continue
        flag = m.group(0).lower()
        hint = "SECRET_VALUE"
        for prefix, name in _FLAG_HINTS:
            if flag.startswith(prefix):
                hint = name
                break
        other.append(_make("flag_value", hint, start, end, text, context))

    # A finding overlapping a URL password span loses to the URL finding.
    kept_other = []
    for f in other:
        clash = False
        for u in url_findings:
            if f["start"] < u["end"] and u["start"] < f["end"]:
                clash = True
                break
        if not clash:
            kept_other.append(f)

    return _dedupe(url_findings + kept_other)


def scan_text_rules(rules, source_label):
    """Scan a list of rule strings; each finding gets rule_index and rule."""
    results = []
    if not isinstance(rules, list):
        return results
    for index, rule in enumerate(rules):
        if not isinstance(rule, str):
            continue
        for f in find_secrets_in_text(rule, source_label):
            f["rule_index"] = index
            f["rule"] = rule
            results.append(f)
    return results


def _scan_env_dict(env, context_prefix):
    """Scan the string values of an env dict."""
    results = []
    if not isinstance(env, dict):
        return results
    for key, value in env.items():
        if not isinstance(value, str):
            continue
        context = "%s:%s" % (context_prefix, key)
        found = find_secrets_in_text(value, context)
        if (
            context_prefix == "env"
            and SENSITIVE_NAME_RE.search(str(key))
            and len(value) >= 8
            and not value.startswith("$")
        ):
            found.append(_make("env_value", str(key).upper(), 0, len(value), value, context))
            found = _dedupe(found)
        results.extend(found)
    return results


def scan_settings_file(path):
    """Parse one settings JSON file and return its findings."""
    path = Path(path)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        return {"path": str(path), "error": "invalid JSON: %s" % exc, "findings": []}
    except OSError as exc:
        return {"path": str(path), "error": "cannot read: %s" % exc.strerror, "findings": []}

    findings = []
    if isinstance(data, dict):
        perms = data.get("permissions")
        if isinstance(perms, dict):
            findings.extend(scan_text_rules(perms.get("allow"), "allow"))
            findings.extend(scan_text_rules(perms.get("deny"), "deny"))

        findings.extend(_scan_env_dict(data.get("env"), "env"))

        servers = data.get("mcpServers")
        if isinstance(servers, dict):
            for name, server in servers.items():
                if not isinstance(server, dict):
                    continue
                label = "mcp:%s" % name
                findings.extend(scan_text_rules(server.get("args"), label))
                env = server.get("env")
                if isinstance(env, dict):
                    for key, value in env.items():
                        if not isinstance(value, str):
                            continue
                        for f in find_secrets_in_text(value, label):
                            findings.append(f)

    for f in findings:
        f["file"] = str(path)
    return {"path": str(path), "error": None, "findings": findings}


def discover_settings_files(root):
    """Return a sorted list of existing settings files under a project root."""
    root = Path(root)
    found = set()
    for rel in SETTINGS_FILENAMES:
        candidate = root / rel
        if candidate.is_file():
            found.add(candidate)
    home = os.path.expanduser("~")
    if os.path.realpath(str(root)) == os.path.realpath(home):
        home_file = Path(os.path.expanduser("~/.claude/settings.json"))
        if home_file.is_file():
            found.add(home_file)
    return sorted(found)


def pick_var_name(finding, used_names):
    """Choose a free env var name for a finding and reserve it in used_names."""
    base = str(finding.get("var_hint", "")).upper()
    if not VAR_NAME_RE.match(base):
        base = "SECRET_VALUE"
    name = base
    counter = 2
    while name in used_names:
        name = "%s_%d" % (base, counter)
        counter += 1
    used_names.add(name)
    return name


def rewrite_rule_text(rule, findings, used_names=None):
    """Replace each finding span with ${VAR}; return (new_rule, var_names)."""
    if used_names is None:
        used_names = set()
    ordered = sorted(findings, key=lambda f: f["start"])
    names = [pick_var_name(f, used_names) for f in ordered]
    new_rule = rule
    for f, name in reversed(list(zip(ordered, names))):
        new_rule = new_rule[: f["start"]] + "${" + name + "}" + new_rule[f["end"]:]
    return new_rule, names


def _group_by(findings, key):
    groups = {}
    for f in findings:
        groups.setdefault(f[key], []).append(f)
    return groups


def _rewrite_one(text, findings, used_names, diff, all_vars):
    """Rewrite one string, record a masked diff entry, return the new text."""
    spans = [(f["start"], f["end"]) for f in sorted(findings, key=lambda f: f["start"])]
    new_text, names = rewrite_rule_text(text, findings, used_names)
    diff.append({"before": mask_text(text, spans), "after": new_text})
    all_vars.extend(names)
    return new_text


def _rewrite_rule_list(rules, label, used_names, diff, all_vars):
    """Rewrite secret-bearing strings in a list in place; return the change count."""
    if not isinstance(rules, list):
        return 0
    changed = 0
    groups = _group_by(scan_text_rules(rules, label), "rule_index")
    for index in sorted(groups):
        rules[index] = _rewrite_one(rules[index], groups[index], used_names, diff, all_vars)
        changed += 1
    return changed


def _rewrite_env_dict(env, context_prefix, used_names, diff, all_vars):
    """Rewrite secret-bearing values of an env dict in place; return the change count."""
    if not isinstance(env, dict):
        return 0
    changed = 0
    groups = _group_by(_scan_env_dict(env, context_prefix), "context")
    for key in list(env.keys()):
        context = "%s:%s" % (context_prefix, key)
        if context in groups and isinstance(env[key], str):
            env[key] = _rewrite_one(env[key], groups[context], used_names, diff, all_vars)
            changed += 1
    return changed


def rewrite_settings_file(path, dry_run=False, force=False):
    """Rewrite secrets in one settings file into ${VAR} references."""
    path = Path(path)
    try:
        data = json.loads(path.read_bytes().decode("utf-8"))
    except (ValueError, OSError) as exc:
        return {
            "path": str(path),
            "error": "invalid JSON: %s" % exc,
            "changed": 0,
            "backup": None,
            "vars": [],
        }

    scan = scan_settings_file(path)
    if not scan["findings"]:
        return {
            "path": str(path),
            "error": None,
            "changed": 0,
            "backup": None,
            "vars": [],
            "diff": [],
        }

    used_names = set()
    all_vars = []
    diff = []
    changed = 0
    if isinstance(data, dict):
        perms = data.get("permissions")
        if isinstance(perms, dict):
            for section in ("allow", "deny"):
                changed += _rewrite_rule_list(
                    perms.get(section), section, used_names, diff, all_vars
                )
        changed += _rewrite_env_dict(data.get("env"), "env", used_names, diff, all_vars)
        servers = data.get("mcpServers")
        if isinstance(servers, dict):
            for name, server in servers.items():
                if not isinstance(server, dict):
                    continue
                label = "mcp:%s" % name
                changed += _rewrite_rule_list(
                    server.get("args"), label, used_names, diff, all_vars
                )
                env = server.get("env")
                if isinstance(env, dict):
                    for key in list(env.keys()):
                        value = env[key]
                        if not isinstance(value, str):
                            continue
                        found = find_secrets_in_text(value, label)
                        if found:
                            env[key] = _rewrite_one(value, found, used_names, diff, all_vars)
                            changed += 1

    backup_path = None
    if not dry_run:
        backup = path.with_name(path.name + ".bak")
        if backup.exists() and not force:
            return {
                "path": str(path),
                "error": "backup exists, use --force to overwrite",
                "changed": 0,
                "backup": None,
                "vars": [],
                "diff": [],
            }
        backup.write_bytes(path.read_bytes())
        backup_path = str(backup)
        with open(str(path), "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2)
            handle.write("\n")

    return {
        "path": str(path),
        "error": None,
        "changed": changed,
        "backup": backup_path,
        "vars": sorted(set(all_vars)),
        "diff": diff,
    }


def git_repo_root(path):
    """Return the git repo root for a path as a Path, or None."""
    path = Path(path)
    try:
        target = path.parent if path.is_file() else path
        proc = subprocess.run(
            ["git", "-C", str(target), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None
        return Path(proc.stdout.strip())
    except Exception:
        return None


def _is_global_exclude(source):
    return (
        ".config/git/ignore" in source
        or source.endswith("exclude")
        or source == "core.excludesFile"
    )


def check_ignore_status(path):
    """Report whether a settings file is tracked or git-ignored."""
    path = Path(path)
    result = {
        "tracked": False,
        "ignored": False,
        "ignore_source": None,
        "repo": None,
        "covered_by_repo_ignore": False,
    }
    repo = git_repo_root(path)
    if repo is None:
        return result
    result["repo"] = str(repo)
    target = str(path.resolve())
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "ls-files", "--", target],
            capture_output=True,
            text=True,
            timeout=10,
        )
        result["tracked"] = bool(proc.stdout.strip())
        proc = subprocess.run(
            ["git", "-C", str(repo), "check-ignore", "-v", "--", target],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0:
            result["ignored"] = True
            source = proc.stdout.strip().split(":", 1)[0]
            result["ignore_source"] = source
            result["covered_by_repo_ignore"] = (
                os.path.basename(source) == ".gitignore" and not _is_global_exclude(source)
            )
    except Exception:
        result["tracked"] = False
        result["ignored"] = False
        result["ignore_source"] = None
        result["covered_by_repo_ignore"] = False
    return result


def history_audit(path):
    """Check git history of a settings file for commits and leaked secrets."""
    path = Path(path)
    out = {
        "path": str(path),
        "error": None,
        "repo": None,
        "commits": [],
        "secret_in_history": False,
        "tracked": False,
        "ignored": False,
        "ignore_source": None,
        "covered_by_repo_ignore": False,
    }
    repo = git_repo_root(path)
    if repo is None:
        out["error"] = "not inside a git repository"
        return out
    out["repo"] = str(repo)
    status = check_ignore_status(path)
    for key in ("tracked", "ignored", "ignore_source", "covered_by_repo_ignore"):
        out[key] = status[key]

    target = str(path.resolve())
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo), "log", "--all", "--format=%H%x09%ci%x09%s", "--", target],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError("git log failed")
        for line in proc.stdout.splitlines():
            parts = line.split("\t", 2)
            if len(parts) == 3:
                out["commits"].append({"hash": parts[0], "date": parts[1], "subject": parts[2]})
    except Exception:
        out["error"] = "git log failed"
        out["commits"] = []
        return out

    try:
        values = [f["value"] for f in scan_settings_file(path)["findings"] if f["value"]]
        if not values:
            return out
        proc = subprocess.run(
            ["git", "-C", str(repo), "log", "--all", "--format=%H", "--", target],
            capture_output=True,
            text=True,
            timeout=15,
        )
        hashes = proc.stdout.split()[:50]
        rel = os.path.relpath(os.path.realpath(target), os.path.realpath(str(repo)))
        rel = rel.replace(os.sep, "/")
        for h in hashes:
            shown = subprocess.run(
                ["git", "-C", str(repo), "show", h + ":" + rel],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if shown.returncode != 0:
                continue
            if any(value in shown.stdout for value in values):
                out["secret_in_history"] = True
                break
    except Exception:
        out["secret_in_history"] = False
    return out


HOOK_SCRIPT = """#!/bin/sh
# allowrule pre-commit hook: block commits while allow rules contain secrets.
root=$(git rev-parse --show-toplevel) || exit 0
cd "$root" || exit 0
if ! command -v allowrule >/dev/null 2>&1; then
  exit 0
fi
if ! allowrule scan --quiet . ; then
  echo "allowrule: secrets found in agent settings files." >&2
  echo "Run 'allowrule scan' to see them, then 'allowrule rewrite' to fix." >&2
  exit 1
fi
exit 0
"""


def install_hook(repo_root):
    """Write the pre-commit hook into repo_root/.git/hooks and return its path."""
    hooks_dir = Path(repo_root) / ".git" / "hooks"
    if not hooks_dir.is_dir():
        raise FileNotFoundError("no .git/hooks directory found in %s" % repo_root)
    hook_path = hooks_dir / "pre-commit"
    hook_path.write_text(HOOK_SCRIPT, encoding="utf-8")
    os.chmod(str(hook_path), 0o755)
    return str(hook_path)


def format_finding(f):
    """Return an output-safe dict for a finding. Never includes the value."""
    if "rule" in f:
        rule_masked = mask_text(f["rule"], [(f["start"], f["end"])])
    else:
        rule_masked = "****" + " in env " + str(f.get("context", ""))
    digest = hashlib.sha256(f["value"].encode("utf-8")).hexdigest()
    return {
        "file": f.get("file"),
        "rule_index": f.get("rule_index"),
        "context": f.get("context"),
        "kind": f.get("kind"),
        "var_hint": f.get("var_hint"),
        "rule_masked": rule_masked,
        "value_fingerprint": "sha256:" + digest[:12],
    }


def _collect_targets(args):
    """Return (files, error). One path arg, or the current directory."""
    if args.path:
        target = Path(args.path)
        if target.is_file():
            return [target], None
        if not target.is_dir():
            return [], "no such file or directory: %s" % args.path
    else:
        target = Path.cwd()
    if target.is_file():
        return [target], None
    files = list(discover_settings_files(target))
    if target.resolve() == Path.cwd().resolve():
        global_file = Path.home() / ".claude" / "settings.json"
        if global_file.is_file():
            known = set(str(p.resolve()) for p in files)
            if str(global_file.resolve()) not in known:
                files.append(global_file)
    return files, None


def _yn(flag):
    return "yes" if flag else "no"


def cmd_scan(args):
    files, err = _collect_targets(args)
    if err:
        print("ERROR: %s" % err, file=sys.stderr)
        return 2
    if not files:
        print("No agent settings files found.")
        return 0

    reports = []
    total = 0
    files_with_findings = 0
    for path in files:
        scan = scan_settings_file(path)
        status = check_ignore_status(path)
        findings = scan["findings"]
        if scan["error"]:
            print("ERROR %s: %s" % (scan["path"], scan["error"]), file=sys.stderr)
        total += len(findings)
        if findings:
            files_with_findings += 1
        reports.append((scan, status))

    if args.json:
        out_files = []
        for scan, status in reports:
            out_files.append(
                {
                    "path": scan["path"],
                    "error": scan["error"],
                    "findings": [format_finding(f) for f in scan["findings"]],
                    "tracked": status["tracked"],
                    "ignored": status["ignored"],
                    "ignore_source": status["ignore_source"],
                    "covered_by_repo_ignore": status["covered_by_repo_ignore"],
                }
            )
        print(json.dumps({"files": out_files, "total_findings": total}, indent=2))
        return 1 if total else 0

    if args.quiet:
        if total:
            print("%d findings in %d files" % (total, files_with_findings))
        return 1 if total else 0

    for scan, status in reports:
        for f in scan["findings"]:
            item = format_finding(f)
            if item["rule_index"] is None:
                where = "[env]"
            else:
                where = "[rule %d]" % item["rule_index"]
            print(
                "%s %s (%s) %s: %s"
                % (scan["path"], where, item["context"], item["kind"], item["rule_masked"])
            )
        line = "%s: tracked=%s, ignored=%s, repo .gitignore covers it=%s" % (
            scan["path"],
            _yn(status["tracked"]),
            _yn(status["ignored"]),
            _yn(status["covered_by_repo_ignore"]),
        )
        if status["ignored"] and not status["covered_by_repo_ignore"]:
            line += " (global excludes only, does NOT travel with the repo)"
        print(line)
    if total:
        print("%d finding(s) in %d file(s)." % (total, files_with_findings))
        return 1
    print("Clean: no secrets found in %d file(s)." % len(files))
    return 0


def cmd_rewrite(args):
    files, err = _collect_targets(args)
    if err:
        print("ERROR: %s" % err, file=sys.stderr)
        return 2
    if not files:
        print("No agent settings files found.")
        return 0

    results = []
    failed = False
    for path in files:
        res = rewrite_settings_file(path, dry_run=args.dry_run, force=args.force)
        if res.get("error"):
            print("ERROR %s: %s" % (res["path"], res["error"]), file=sys.stderr)
            failed = True
        results.append(res)

    total_changed = sum(r.get("changed", 0) for r in results)
    if args.json:
        print(json.dumps({"files": results, "total_changed": total_changed}, indent=2))
        return 2 if failed else 0

    all_vars = set()
    for res in results:
        if res.get("error"):
            continue
        for entry in res.get("diff", []):
            print("  - %s" % entry["before"])
            print("  + %s" % entry["after"])
        backup = res.get("backup") or ("none (dry run)" if args.dry_run else "none")
        print("%s: %d rule(s) rewritten, backup: %s" % (res["path"], res["changed"], backup))
        all_vars.update(res.get("vars", []))
    for name in sorted(all_vars):
        print("export %s=  # fill in before sourcing" % name)
    print(
        "Rewrite complete. Fill in the export lines above, source them, then re-run "
        "your agent. Rotate any secret that was ever committed before trusting the rewrite."
    )
    return 2 if failed else 0


def cmd_history(args):
    audit = history_audit(args.path)
    if args.json:
        print(json.dumps(audit, indent=2))
    elif audit["error"]:
        print("ERROR %s: %s" % (audit["path"], audit["error"]), file=sys.stderr)
    else:
        commits = audit["commits"]
        print("%s: %d commit(s) touched this file." % (audit["path"], len(commits)))
        for c in commits:
            print("  %s %s %s" % (c["hash"][:8], c["date"], c["subject"]))
        print(
            "Tracked: %s. Ignored: %s (source: %s)."
            % (_yn(audit["tracked"]), _yn(audit["ignored"]), audit["ignore_source"] or "none")
        )
        print("Repo .gitignore covers it: %s." % _yn(audit["covered_by_repo_ignore"]))
        if audit["secret_in_history"]:
            print(
                "ROTATE FIRST: a secret value from this file appears in git history. "
                "Rotation comes before untracking or cleanup."
            )
        else:
            print("No secret value from this file was found in git history.")
    if audit["error"]:
        return 2
    return 1 if audit["secret_in_history"] else 0


def cmd_hook(args):
    if args.install:
        repo = git_repo_root(Path.cwd())
        if repo is None:
            print("ERROR: not inside a git repository", file=sys.stderr)
            return 2
        hook_path = install_hook(repo)
        print("Installed pre-commit hook at %s." % hook_path)
        return 0
    sys.stdout.write(HOOK_SCRIPT)
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="allowrule",
        description="Rewrite agent allow-rule secrets as env var references, "
        "and audit their git history.",
    )
    parser.add_argument("--version", action="version", version="allowrule " + VERSION)
    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="find secrets in agent settings files")
    p_scan.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Settings file or directory to scan (default: current directory)",
    )
    p_scan.add_argument("--json", action="store_true", help="JSON output")
    p_scan.add_argument("--quiet", action="store_true", help="only print a summary")
    p_scan.add_argument("--strict", action="store_true", help="exit 1 on any finding")

    p_rewrite = sub.add_parser("rewrite", help="rewrite secrets as ${VAR} references")
    p_rewrite.add_argument("path", nargs="?", default=None, help="Settings file or directory")
    p_rewrite.add_argument("--json", action="store_true", help="JSON output")
    p_rewrite.add_argument("--dry-run", action="store_true", help="show changes, write nothing")
    p_rewrite.add_argument("--force", action="store_true", help="overwrite an existing backup")

    p_history = sub.add_parser("history", help="audit git history of a settings file")
    p_history.add_argument(
        "path", nargs="?", default=".claude/settings.local.json", help="Settings file path"
    )
    p_history.add_argument("--json", action="store_true", help="JSON output")

    p_hook = sub.add_parser("hook", help="print or install a pre-commit hook")
    p_hook.add_argument("--install", action="store_true", help="install into .git/hooks")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return 2
    handlers = {
        "scan": cmd_scan,
        "rewrite": cmd_rewrite,
        "history": cmd_history,
        "hook": cmd_hook,
    }
    try:
        return handlers[args.command](args)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print("ERROR: %s: %s" % (type(exc).__name__, exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
