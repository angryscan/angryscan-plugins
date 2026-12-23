#!/usr/bin/env bash
set -euo pipefail

IFS= read -r -d '' PY_SCRIPT <<'PYEOF' || true
"""ADS Antigravity PreToolUse guard hook.

Always exits 0 and emits strict protojson camelCase JSON on stdout:
  - {"decision": "allow"} to allow
  - {"decision": "deny", "reason": "..."} to block
"""

import json
import os
from pathlib import PurePosixPath
import posixpath
import re
import shlex
import sys

EXPECTED_AUTHOR = "StellaLupus <soulofpain.k@gmail.com>"
EXPECTED_AUTHOR_NAME = "StellaLupus"
EXPECTED_AUTHOR_EMAIL = "soulofpain.k@gmail.com"

EXTERNAL_STORE_DIRS = frozenset({"ads_plans", "ads-plans"})

FORBIDDEN_DIR_COMPONENTS = frozenset({
    ".agent",
    ".claude",
    ".gemini",
    ".cursor",
    ".opencode",
    ".llm-loop",
})

FORBIDDEN_FILENAMES = frozenset({
    ".llm-loop.toml",
    ".mcp.json",
    "opencode.json",
    "opencode.jsonc",
    "CLAUDE.md",
    "GEMINI.md",
    ".token-savior-cache.json",
})

FORBIDDEN_EXACT_PATHS = frozenset({
    ".agents/mcp_config.json",
})

FORBIDDEN_AGENT_SKILL_PREFIXES = ("ads-", "openspec")

CO_AUTHORED_RE = re.compile(r"\bco-authored-by\b", re.IGNORECASE)

AI_NAMES = (
    r"(?:claude(?:\s+code)?|gemini|chatgpt|gpt-\d[\w.-]*|openai|anthropic|"
    r"github\s+copilot|copilot|cursor|windsurf|antigravity|opencode|llm)\b"
)
AI_OR_GENERIC = rf"(?:{AI_NAMES}|an?\s+ai\b|ai\b)"
AI_ATTR_BY_NAMES = (
    r"(?:claude(?:\s+code)?\b|gemini\b|chatgpt\b|github\s+copilot\b|copilot\b|"
    r"cursor\b|windsurf\b|antigravity\b|opencode\b|an?\s+ai\b|ai\b|llm\b)"
)

AI_ATTRIBUTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        rf"\b(?:assisted-by|generated-by|signed-off-by)\s*:.*\b(?:{AI_NAMES}|ai\b)",
        re.IGNORECASE,
    ),
    re.compile(r"\bai-(?:assisted|generated)\s*:", re.IGNORECASE),
    re.compile(
        rf"\b(?:generated|authored|written|created)\s+with\s+[*_`\[\s]{{0,6}}{AI_OR_GENERIC}",
        re.IGNORECASE,
    ),
    re.compile(
        rf"\b(?:generated|authored|written)\s+by\s+[*_`\[\s]{{0,6}}{AI_ATTR_BY_NAMES}",
        re.IGNORECASE,
    ),
    re.compile(r"claude\.com/claude-code|noreply@anthropic\.com", re.IGNORECASE),
]

ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(.*)$")
GIT_GLOBAL_VALUE_OPTS = frozenset({
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
})
GIT_ADD_VALUE_OPTS = frozenset({"--pathspec-from-file", "--chmod"})


def allow() -> int:
    print(json.dumps({"decision": "allow"}))
    return 0


def deny(reason: str) -> int:
    print(json.dumps({"decision": "deny", "reason": reason}))
    return 0


def is_local_openspec_path(raw_path: str, cwd: str) -> bool:
    cleaned = raw_path.strip().strip("'\"")
    if not cleaned:
        return False
    cleaned = os.path.expanduser(cleaned).replace("\\", "/")
    if not cleaned.startswith("/") and cwd:
        base = os.path.expanduser(cwd).replace("\\", "/")
        norm = posixpath.normpath(posixpath.join(base, cleaned))
    else:
        norm = posixpath.normpath(cleaned)
    parts = PurePosixPath(norm).parts
    if "openspec" not in parts:
        return False
    idx = parts.index("openspec")
    if any(p in EXTERNAL_STORE_DIRS for p in parts[:idx]):
        return False
    return True


def is_forbidden_git_add_path(raw_path: str, cwd: str = "") -> bool:
    cleaned = raw_path.strip().replace("\\", "/")
    if not cleaned:
        return False
    # Strip git pathspec magic prefixes like :(top,literal) or :/
    if cleaned.startswith(":("):
        end = cleaned.find(")")
        if end != -1:
            cleaned = cleaned[end + 1 :]
    elif cleaned.startswith(":/"):
        cleaned = cleaned[2:]
    elif cleaned.startswith(":"):
        cleaned = cleaned[1:]
    spec_path = cleaned
    cleaned = cleaned.lstrip("/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or cleaned == ".":
        return False
    norm = posixpath.normpath(cleaned)
    if norm in FORBIDDEN_EXACT_PATHS:
        return True
    parts = PurePosixPath(norm).parts
    if (
        len(parts) >= 3
        and parts[0] == ".agents"
        and parts[1] == "skills"
        and parts[2].startswith(FORBIDDEN_AGENT_SKILL_PREFIXES)
    ):
        return True
    for part in parts:
        if part in FORBIDDEN_DIR_COMPONENTS:
            return True
        if part == "openspec" and is_local_openspec_path(spec_path, cwd):
            return True
    if parts and parts[-1] in FORBIDDEN_FILENAMES:
        return True
    return False


def normalize_shell_escapes(text: str) -> str:
    """Expand literal \\n/\\r/\\t escapes (as in printf/echo -e) for attribution matching."""
    return text.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")


def has_ai_attribution(text: str) -> bool:
    expanded = normalize_shell_escapes(text)
    return any(p.search(expanded) for p in AI_ATTRIBUTION_PATTERNS)


def check_write_or_edit(args: dict, cwd: str) -> str | None:
    path = args.get("Path") or args.get("path") or ""
    if not isinstance(path, str) or not path.strip():
        return None

    if is_local_openspec_path(path, cwd):
        return (
            "Do not create or edit files under a code repo's openspec/ directory. "
            "Use the external store via `--store ads-plans`."
        )
    return None


def split_pipelines(cmd: str) -> list[str]:
    """Split shell command into pipeline units on unquoted ;, &&, ||, or newline,
    preserving quoted strings, subshells, and heredocs.
    """
    pipelines: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(cmd)
    in_single = False
    in_double = False
    subshell_depth = 0
    pending_heredocs: list[tuple[str, bool]] = []

    while i < n:
        ch = cmd[i]

        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue

        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
            i += 2
            continue

        if in_double:
            buf.append(ch)
            if ch == '"':
                in_double = False
            elif ch == "$" and i + 1 < n and cmd[i + 1] == "(":
                buf.append("(")
                subshell_depth += 1
                i += 2
                continue
            elif ch == ")" and subshell_depth > 0:
                subshell_depth -= 1
            i += 1
            continue

        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(":
            subshell_depth += 1
            buf.append("$(")
            i += 2
            continue
        if ch == "(":
            subshell_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")" and subshell_depth > 0:
            subshell_depth -= 1
            buf.append(ch)
            i += 1
            continue

        if ch == "<" and i + 1 < n and cmd[i + 1] == "<" and (i + 2 >= n or cmd[i + 2] != "<"):
            buf.append("<<")
            j = i + 2
            strip_tabs = False
            if j < n and cmd[j] == "-":
                strip_tabs = True
                buf.append("-")
                j += 1
            while j < n and cmd[j] in " \t":
                buf.append(cmd[j])
                j += 1
            delim_chars: list[str] = []
            while j < n and cmd[j] not in " \t\r\n;|&()<>":
                c = cmd[j]
                buf.append(c)
                if c not in "'\"\\":
                    delim_chars.append(c)
                j += 1
            delim = "".join(delim_chars)
            if delim:
                pending_heredocs.append((delim, strip_tabs))
            i = j
            continue

        if ch == "\n":
            buf.append(ch)
            i += 1
            if pending_heredocs:
                while pending_heredocs and i < n:
                    delim, strip_tabs = pending_heredocs.pop(0)
                    while i < n:
                        nl = cmd.find("\n", i)
                        if nl == -1:
                            line = cmd[i:]
                            buf.append(line)
                            i = n
                        else:
                            line = cmd[i : nl + 1]
                            buf.append(line)
                            i = nl + 1
                        check_line = line.rstrip("\r\n")
                        if strip_tabs:
                            check_line = check_line.lstrip("\t")
                        if check_line == delim:
                            break
                if subshell_depth == 0:
                    seg = "".join(buf).strip()
                    if seg:
                        pipelines.append(seg)
                    buf = []
                continue
            if subshell_depth == 0:
                seg = "".join(buf).strip()
                if seg:
                    pipelines.append(seg)
                buf = []
            continue

        if subshell_depth == 0:
            if ch == ";":
                seg = "".join(buf).strip()
                if seg:
                    pipelines.append(seg)
                buf = []
                i += 1
                continue
            if ch in "&|" and i + 1 < n and cmd[i + 1] == ch:
                seg = "".join(buf).strip()
                if seg:
                    pipelines.append(seg)
                buf = []
                i += 2
                continue

        buf.append(ch)
        i += 1

    seg = "".join(buf).strip()
    if seg:
        pipelines.append(seg)
    return pipelines


def split_stages(pipeline: str) -> list[str]:
    """Split a pipeline on unquoted single `|` (outside subshells and heredoc bodies)."""
    stages: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(pipeline)
    in_single = False
    in_double = False
    subshell_depth = 0
    saw_heredoc = False

    while i < n:
        ch = pipeline[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(pipeline[i + 1])
            i += 2
            continue
        if in_double:
            buf.append(ch)
            if ch == '"':
                in_double = False
            elif ch == "$" and i + 1 < n and pipeline[i + 1] == "(":
                buf.append("(")
                subshell_depth += 1
                i += 2
                continue
            elif ch == ")" and subshell_depth > 0:
                subshell_depth -= 1
            i += 1
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "$" and i + 1 < n and pipeline[i + 1] == "(":
            subshell_depth += 1
            buf.append("$(")
            i += 2
            continue
        if ch == "(":
            subshell_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")" and subshell_depth > 0:
            subshell_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if ch == "<" and i + 1 < n and pipeline[i + 1] == "<" and (i + 2 >= n or pipeline[i + 2] != "<"):
            saw_heredoc = True
            buf.append("<<")
            i += 2
            continue
        if ch == "\n" and saw_heredoc and subshell_depth == 0:
            # Rest is heredoc body belonging to the pipeline; keep attached to current stage
            buf.append(pipeline[i:])
            break
        if ch == "|" and subshell_depth == 0:
            if i + 1 < n and pipeline[i + 1] == "&":
                seg = "".join(buf).strip()
                if seg:
                    stages.append(seg)
                buf = []
                i += 2
                continue
            seg = "".join(buf).strip()
            if seg:
                stages.append(seg)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1

    seg = "".join(buf).strip()
    if seg:
        stages.append(seg)
    return stages


def strip_heredoc_body(stage: str) -> str:
    """Return command header before any top-level heredoc body."""
    i = 0
    n = len(stage)
    in_single = False
    in_double = False
    subshell_depth = 0
    saw_heredoc = False
    while i < n:
        ch = stage[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_double:
            if ch == '"':
                in_double = False
            elif ch == "$" and i + 1 < n and stage[i + 1] == "(":
                subshell_depth += 1
                i += 2
                continue
            elif ch == ")" and subshell_depth > 0:
                subshell_depth -= 1
            i += 1
            continue
        if ch == "'":
            in_single = True
        elif ch == '"':
            in_double = True
        elif ch == "$" and i + 1 < n and stage[i + 1] == "(":
            subshell_depth += 1
            i += 2
            continue
        elif ch == "(":
            subshell_depth += 1
        elif ch == ")" and subshell_depth > 0:
            subshell_depth -= 1
        elif ch == "<" and i + 1 < n and stage[i + 1] == "<" and (i + 2 >= n or stage[i + 2] != "<"):
            saw_heredoc = True
            i += 2
            continue
        elif ch == "\n" and saw_heredoc and subshell_depth == 0:
            return stage[:i]
        i += 1
    return stage


def extract_output_redirections(stage_head: str) -> list[str]:
    """Extract unquoted `>` / `>>` redirection targets from a command stage."""
    targets: list[str] = []
    i = 0
    n = len(stage_head)
    in_single = False
    in_double = False

    while i < n:
        ch = stage_head[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if in_double:
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == ">":
            j = i + 1
            if j < n and stage_head[j] == ">":
                j += 1
            elif j < n and stage_head[j] == "|":
                j += 1
            if j < n and stage_head[j] == "&":
                i = j + 1
                continue
            while j < n and stage_head[j] in " \t":
                j += 1
            start = j
            q: str | None = None
            tok: list[str] = []
            while j < n:
                c = stage_head[j]
                if q is not None:
                    if c == q:
                        q = None
                    elif c == "\\" and q == '"' and j + 1 < n:
                        j += 1
                        tok.append(stage_head[j])
                    else:
                        tok.append(c)
                else:
                    if c in "'\"":
                        q = c
                    elif c == "\\" and j + 1 < n:
                        j += 1
                        tok.append(stage_head[j])
                    elif c in " \t\r\n;|&()<>":
                        break
                    else:
                        tok.append(c)
                j += 1
            if j > start:
                targets.append("".join(tok))
            i = j
            continue
        i += 1
    return targets


def strip_shell_comments(stage_head: str) -> str:
    """Strip POSIX shell comments (# at start of a word outside quotes)."""
    out: list[str] = []
    i = 0
    n = len(stage_head)
    in_single = False
    in_double = False
    at_word_start = True

    while i < n:
        ch = stage_head[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            at_word_start = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            out.append(ch)
            out.append(stage_head[i + 1])
            at_word_start = False
            i += 2
            continue
        if in_double:
            out.append(ch)
            if ch == '"':
                in_double = False
            at_word_start = False
            i += 1
            continue
        if ch == "#" and at_word_start:
            nl = stage_head.find("\n", i)
            if nl == -1:
                break
            out.append("\n")
            at_word_start = True
            i = nl + 1
            continue
        if ch == "'":
            in_single = True
            at_word_start = False
        elif ch == '"':
            in_double = True
            at_word_start = False
        elif ch in " \t\r\n":
            at_word_start = True
        else:
            at_word_start = False
        out.append(ch)
        i += 1
    return "".join(out)


def tokenize(stage_head: str) -> tuple[list[str], bool]:
    cleaned = strip_shell_comments(stage_head)
    try:
        return shlex.split(cleaned), False
    except ValueError:
        return [tok.strip("'\"") for tok in cleaned.split() if tok.strip("'\"")], True


def unwrap_command(tokens: list[str]) -> tuple[dict[str, str], list[str]]:
    env_vars: dict[str, str] = {}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        m = ENV_ASSIGN_RE.match(tok)
        if m:
            key, val = tok.split("=", 1)
            env_vars[key] = val
            i += 1
            continue
        base = PurePosixPath(tok).name
        if base in {"command", "time"}:
            i += 1
            while i < len(tokens) and tokens[i].startswith("-"):
                i += 1
            continue
        if base == "env":
            i += 1
            while i < len(tokens):
                if tokens[i] in {"-u", "-C", "--chdir"}:
                    i += 2
                elif tokens[i].startswith("-"):
                    i += 1
                elif ENV_ASSIGN_RE.match(tokens[i]):
                    key, val = tokens[i].split("=", 1)
                    env_vars[key] = val
                    i += 1
                else:
                    break
            continue
        break
    return env_vars, tokens[i:]


def check_openspec_command(args: list[str]) -> str | None:
    if "--help" in args or "-h" in args:
        return None
    has_store = False
    positionals: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            positionals.extend(args[i + 1 :])
            break
        if tok == "--store":
            if i + 1 < len(args) and not args[i + 1].startswith("-"):
                has_store = True
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("--store="):
            if tok.split("=", 1)[1].strip():
                has_store = True
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(tok)
        i += 1

    if "init" in positionals[:2]:
        return (
            "Do not run `openspec init` inside a code repo. "
            "Use the external store via `--store ads-plans`."
        )

    is_mutating = (
        (len(positionals) >= 2 and positionals[0] == "new" and positionals[1] == "change")
        or (len(positionals) >= 1 and positionals[0] in {"archive", "sync"})
    )
    if is_mutating and not has_store:
        return (
            "Mutating `openspec` subcommands (`new change`, `archive`, `sync`) require "
            "`--store` (e.g. `--store ads-plans`). Do not create or mutate local openspec/."
        )
    return None


def check_fs_create_openspec(cmd_name: str, args: list[str], cwd: str) -> str | None:
    targets: list[str] = []
    non_flags: list[str] = []
    after_dd = False
    is_dir_mode = False
    value_opts_by_cmd: dict[str, set[str]] = {
        "mkdir": {"-m", "--mode", "-Z", "--context"},
        "touch": {"-d", "--date", "-r", "--reference", "-t"},
        "tee": {"--output-error"},
        "install": {"-g", "--group", "-m", "--mode", "-o", "--owner", "-S", "--suffix", "-Z"},
        "cp": {"-S", "--suffix", "--backup"},
        "mv": {"-S", "--suffix", "--backup"},
    }
    val_opts = value_opts_by_cmd.get(cmd_name, set())

    i = 0
    while i < len(args):
        tok = args[i]
        if not after_dd:
            if tok == "--":
                after_dd = True
                i += 1
                continue
            if cmd_name in {"install", "cp", "mv"} and tok in {"-t", "--target-directory"}:
                if i + 1 < len(args):
                    targets.append(args[i + 1])
                    i += 2
                    continue
            if cmd_name in {"install", "cp", "mv"} and tok.startswith("--target-directory="):
                targets.append(tok.split("=", 1)[1])
                i += 1
                continue
            if cmd_name == "install" and tok in {"-d", "--directory"}:
                is_dir_mode = True
                i += 1
                continue
            if tok in val_opts:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
        non_flags.append(tok)
        i += 1

    if cmd_name in {"mkdir", "touch", "tee"} or (cmd_name == "install" and is_dir_mode):
        targets.extend(non_flags)
    elif non_flags:
        targets.append(non_flags[-1])

    for target in targets:
        if is_local_openspec_path(target, cwd):
            return (
                f"Do not create local openspec/ path ({target!r}) inside a code repo. "
                "Use the external store via `--store ads-plans`."
            )
    return None


def check_git_command(
    args: list[str],
    env_vars: dict[str, str],
    pipeline: str,
    stage_head: str,
    used_fallback: bool,
    cwd: str = "",
) -> str | None:
    git_configs: dict[str, str] = {}
    git_cwd = cwd
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "-c" and i + 1 < len(args):
            kv = args[i + 1]
            if "=" in kv:
                k, v = kv.split("=", 1)
                git_configs[k.strip().lower()] = v.strip()
            i += 2
            continue
        if tok == "-C" and i + 1 < len(args):
            expanded = os.path.expanduser(args[i + 1]).replace("\\", "/")
            if expanded.startswith("/"):
                git_cwd = posixpath.normpath(expanded)
            elif git_cwd:
                git_cwd = posixpath.normpath(posixpath.join(git_cwd, expanded))
            else:
                git_cwd = posixpath.normpath(expanded)
            i += 2
            continue
        if tok in GIT_GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        break

    if i >= len(args):
        return None
    subcmd = args[i]
    sub_args = args[i + 1 :]

    if subcmd == "add":
        after_dd = False
        j = 0
        while j < len(sub_args):
            tok = sub_args[j]
            if not after_dd:
                if tok == "--":
                    after_dd = True
                    j += 1
                    continue
                if tok in GIT_ADD_VALUE_OPTS:
                    j += 2
                    continue
                if tok.startswith("-"):
                    j += 1
                    continue
            if is_forbidden_git_add_path(tok, git_cwd):
                return (
                    f"Do not stage forbidden AI/LLM or openspec/ path with `git add`: {tok!r}."
                )
            j += 1
        return None

    if subcmd == "commit":
        # Check --author flag (skipping value arguments of other commit options)
        commit_value_opts = {
            "-m",
            "--message",
            "-F",
            "--file",
            "-C",
            "--reuse-message",
            "-c",
            "--reedit-message",
            "--fixup",
            "--squash",
            "-t",
            "--template",
            "--date",
            "--trailer",
            "--cleanup",
            "--pathspec-from-file",
        }
        j = 0
        while j < len(sub_args):
            tok = sub_args[j]
            if tok == "--":
                break
            if tok == "--author":
                if j + 1 >= len(sub_args) or sub_args[j + 1].strip() != EXPECTED_AUTHOR:
                    actual = sub_args[j + 1] if j + 1 < len(sub_args) else ""
                    return (
                        f"Forbidden `git commit --author` value {actual!r}; "
                        f"must be {EXPECTED_AUTHOR!r}."
                    )
                j += 2
                continue
            if tok.startswith("--author="):
                actual = tok.split("=", 1)[1].strip()
                if actual != EXPECTED_AUTHOR:
                    return (
                        f"Forbidden `git commit --author` value {actual!r}; "
                        f"must be {EXPECTED_AUTHOR!r}."
                    )
                j += 1
                continue
            if tok in commit_value_opts or re.fullmatch(r"-[a-zA-Z]+m", tok):
                j += 2
                continue
            j += 1

        # Fallback regex only if complex quoting defeated shlex tokenization
        if used_fallback:
            m_author = re.search(
                r"(?:^|\s)--author(?:=|\s+)(?:\"([^\"]*)\"|'([^']*)'|(\S+))",
                stage_head,
            )
            if m_author:
                val = next((g for g in m_author.groups() if g is not None), "").strip()
                if val != EXPECTED_AUTHOR:
                    return (
                        f"Forbidden `git commit --author` value {val!r}; "
                        f"must be {EXPECTED_AUTHOR!r}."
                    )

        if "GIT_AUTHOR_NAME" in env_vars and env_vars["GIT_AUTHOR_NAME"] != EXPECTED_AUTHOR_NAME:
            return (
                f"Forbidden GIT_AUTHOR_NAME {env_vars['GIT_AUTHOR_NAME']!r}; "
                f"must be {EXPECTED_AUTHOR_NAME!r}."
            )
        if "GIT_AUTHOR_EMAIL" in env_vars and env_vars["GIT_AUTHOR_EMAIL"] != EXPECTED_AUTHOR_EMAIL:
            return (
                f"Forbidden GIT_AUTHOR_EMAIL {env_vars['GIT_AUTHOR_EMAIL']!r}; "
                f"must be {EXPECTED_AUTHOR_EMAIL!r}."
            )
        if "user.name" in git_configs and git_configs["user.name"] != EXPECTED_AUTHOR_NAME:
            return (
                f"Forbidden git user.name override {git_configs['user.name']!r}; "
                f"must be {EXPECTED_AUTHOR_NAME!r}."
            )
        if "user.email" in git_configs and git_configs["user.email"] != EXPECTED_AUTHOR_EMAIL:
            return (
                f"Forbidden git user.email override {git_configs['user.email']!r}; "
                f"must be {EXPECTED_AUTHOR_EMAIL!r}."
            )

        expanded_pipeline = normalize_shell_escapes(pipeline)
        if CO_AUTHORED_RE.search(expanded_pipeline):
            return "Commit message must not contain Co-Authored-By trailers."
        if has_ai_attribution(expanded_pipeline):
            return "Commit message must not contain AI attribution trailers or banners."

    return None


def check_gh_command(args: list[str], pipeline: str) -> str | None:
    positionals: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in {"-R", "--repo", "--hostname"}:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        positionals.append(tok)
        i += 1

    if len(positionals) >= 2 and positionals[0] == "pr" and positionals[1] in {"create", "edit"}:
        expanded_pipeline = normalize_shell_escapes(pipeline)
        if CO_AUTHORED_RE.search(expanded_pipeline):
            return "PR title/body must not contain Co-Authored-By."
        if has_ai_attribution(expanded_pipeline):
            return "PR title/body must not contain AI attribution banners."
    return None


def check_run_command(args: dict, cwd: str) -> str | None:
    cmd = args.get("CommandLine") or args.get("commandLine") or ""
    if not isinstance(cmd, str) or not cmd.strip():
        return None

    effective_cwd = cwd
    for pipeline in split_pipelines(cmd):
        stages = split_stages(pipeline)
        for stage in stages:
            stage_head = strip_heredoc_body(stage)

            for redir_target in extract_output_redirections(stage_head):
                if is_local_openspec_path(redir_target, effective_cwd):
                    return (
                        f"Do not write to local openspec/ path ({redir_target!r}) in a code repo. "
                        "Use the external store via `--store ads-plans`."
                    )

            tokens, used_fallback = tokenize(stage_head)
            if not tokens:
                continue
            env_vars, cmd_tokens = unwrap_command(tokens)
            if not cmd_tokens:
                continue

            cmd_name = PurePosixPath(cmd_tokens[0]).name
            rest = cmd_tokens[1:]

            # Track simple `cd <dir>` within a single command chain
            if cmd_name == "cd" and len(stages) == 1:
                cd_target = next((t for t in rest if not t.startswith("-")), "")
                if cd_target and "$" not in cd_target:
                    expanded = os.path.expanduser(cd_target).replace("\\", "/")
                    if expanded.startswith("/"):
                        effective_cwd = posixpath.normpath(expanded)
                    elif effective_cwd:
                        effective_cwd = posixpath.normpath(posixpath.join(effective_cwd, expanded))
                    else:
                        effective_cwd = posixpath.normpath(expanded)
                continue

            # Unwrap `npx openspec ...` / `bunx openspec ...`
            if cmd_name in {"npx", "bunx"} and rest:
                idx = 0
                while idx < len(rest) and rest[idx].startswith("-"):
                    idx += 1
                if idx < len(rest) and PurePosixPath(rest[idx]).name == "openspec":
                    cmd_name = "openspec"
                    rest = rest[idx + 1 :]

            if cmd_name == "openspec":
                reason = check_openspec_command(rest)
                if reason:
                    return reason
            elif cmd_name in {"mkdir", "touch", "tee", "install", "cp", "mv"}:
                reason = check_fs_create_openspec(cmd_name, rest, effective_cwd)
                if reason:
                    return reason
            elif cmd_name == "git":
                reason = check_git_command(
                    rest, env_vars, pipeline, stage_head, used_fallback, effective_cwd
                )
                if reason:
                    return reason
            elif cmd_name == "gh":
                reason = check_gh_command(rest, pipeline)
                if reason:
                    return reason

    return None


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        return deny("Safety hook error (fail-closed): empty stdin payload")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        return deny("Safety hook error (fail-closed): stdin payload is not a JSON object")
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return deny("Safety hook error (fail-closed): missing toolCall object")

    tool_name = tool_call.get("name") or ""
    args = tool_call.get("args")
    if not isinstance(args, dict):
        args = {}
    cwd = payload.get("cwd") or ""
    if not isinstance(cwd, str):
        cwd = ""

    reason: str | None = None
    if tool_name in {"write_file", "edit_file"}:
        reason = check_write_or_edit(args, cwd)
    elif tool_name == "run_command":
        reason = check_run_command(args, cwd)

    if reason:
        return deny(reason)
    return allow()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(json.dumps({"decision": "deny", "reason": f"Safety hook error (fail-closed): {exc}"}))
        raise SystemExit(0)
PYEOF

exec python3 -c "$PY_SCRIPT" "$0"
