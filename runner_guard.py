#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""runner_guard.py — cross-platform validator for ps-agent-runner.

Zero-dependency (Python 3.8+ standard library only).

What it does
------------
* Scans shell commands for dangerous patterns (disk format, recursive delete of
  system roots, registry tampering, AV/firewall disabling, remote pipe-to-shell
  execution, encoded commands, credential access, persistence, ...).
* Validates git clone URLs (HTTPS or scp-like ``git@host:path`` only; rejects
  local paths, ``file://``, ``ext::`` transport, embedded credentials, private
  hosts).
* Validates a JSON job file (``jobs.json``) and prints a readable execution
  plan — the same plan that ``ps_agent_runner.ps1`` shows in dry-run mode.

Exit codes: 0 = clean / allowed, 2 = blocked or invalid usage.

IMPORTANT limitation
--------------------
This validator (and ps_agent_runner.ps1's isolation check) only performs
*program-level pre-checks* — command blocklist regexes, URL checks, workspace
path checks and environment detection. It does NOT enforce OS-level file
system access permissions (kernel / container / VM isolation) on the programs
the runner executes. Do not rely on it to protect a work PC or production
environment; real isolation requires a separate VM / Windows Sandbox /
container.

CLI
---
::

    runner_guard.py check "<command>"
    runner_guard.py check-file commands.txt [--json]
    runner_guard.py check-batch commands.json [--json]   # JSON array of commands
    runner_guard.py check-url <repo-url> [--json]
    runner_guard.py validate-clone-list repos.txt [--json]
    runner_guard.py validate jobs.json [--base DIR] [--json]
    runner_guard.py version
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

VERSION = "1.0.1"

#: 모든 출력에 붙는 정직 고지 (한국어 / English)
ISOLATION_NOTICE = (
    "⚠️ 이 도구는 실행되는 프로그램의 실제 파일 시스템 접근 권한을 OS 수준에서 강제로 "
    "제한하지 못합니다. 격리 확인·경로/명령 블록리스트는 프로그램 레벨 사전 검사일 뿐이며, "
    "회사 PC·운영 환경 보호 수단으로 신뢰하지 마세요. 실제 격리는 별도 VM / "
    "Windows Sandbox / 컨테이너가 필수입니다."
)
ISOLATION_NOTICE_EN = (
    "This tool does NOT enforce OS-level file system access permissions on the "
    "programs it runs. Isolation/workspace/command checks are program-level "
    "pre-checks, not kernel/container/VM isolation. Do not rely on it to protect "
    "a work PC or production environment; real isolation requires a separate "
    "VM / Windows Sandbox / container."
)

EXIT_OK = 0
EXIT_BLOCKED = 2

MAX_COMMAND_LEN = 20000
MAX_JOBS = 500
MAX_REPOS_PER_JOB = 200
MIN_TIMEOUT_SEC = 1
MAX_TIMEOUT_SEC = 86400
DEFAULT_TIMEOUT_SEC = 600
MAX_DEPTH = 50
ALLOWED_SHELLS = ("auto", "pwsh", "powershell", "bash", "sh", "python3", "python")
ALLOWED_JOB_TYPES = ("exec", "clone")
MAX_URL_LEN = 512


# --------------------------------------------------------------------------- #
# Data types
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Rule:
    """One detection rule. ``target`` (optional) must also match."""

    rule_id: str
    severity: str  # "block" | "warn"
    reason: str
    pattern: "re.Pattern[str]"
    target: Optional["re.Pattern[str]"] = None


@dataclass
class Finding:
    rule: str
    severity: str
    reason: str
    excerpt: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "reason": self.reason,
            "excerpt": self.excerpt,
        }


# --------------------------------------------------------------------------- #
# Normalisation
# --------------------------------------------------------------------------- #
def normalize_command(text: str) -> str:
    """Lower-case, NFKC-normalise, strip PowerShell backtick escapes, collapse spaces."""
    s = unicodedata.normalize("NFKC", text)
    # PowerShell line continuation: backtick before newline
    s = re.sub(r"`\s*\r?\n", " ", s)
    s = s.replace("\u00a0", " ").replace("\u200b", "").replace("\ufeff", "")
    s = s.replace("`", "")  # PowerShell escape character: i`e`x -> iex
    s = s.replace("\u2018", "'").replace("\u2019", "'")
    s = s.replace("\u201c", '"').replace("\u201d", '"')
    s = re.sub(r"\s+", " ", s).strip().lower()
    return s


# --------------------------------------------------------------------------- #
# Detection rules
# --------------------------------------------------------------------------- #
_RECURSIVE_DELETE = re.compile(
    r"\b(?:rm|remove-item|ri|rd|rmdir|del|erase)\b[^\n]*"
    r"(?:^|\s)(?:-(?:recurse|rec|r|rf|fr|force|fo)|/(?:s|q))\b"
)

_DANGEROUS_TARGET = re.compile(
    r"(?:^|[\s\"'=])(?:"
    r"/(?=[/\s\"'*;|&]|$)"                                   # "/" or "//"
    r"|/\*"                                                  # "/*"
    r"|/(?:home|usr|etc|bin|sbin|var|boot|dev|lib|lib64|opt|root|proc|sys|mnt|srv)(?=/|\s|[\"'*;|&]|$)"
    r"|[a-z]:\\(?=\s|[\"'*;|&]|$)"                           # "C:\"
    r"|[a-z]:/(?=\s|[\"'*;|&]|$)"                            # "C:/"
    r"|[a-z]:[\\/](?:windows|users|programdata|program files(?: \(x86\))?|system32|system volume information)(?=[\\/\s\"'*;|&]|$)"
    r"|\$env:(?:systemroot|windir|userprofile|programfiles|programdata|appdata|homedrive)(?=[\\/\s\"'*;|&]|$)"
    r"|%(?:systemroot|windir|userprofile|programfiles|programdata|appdata|homedrive)%(?=[\\/\s\"'*;|&]|$)"
    r"|\$home(?=[\\/\s\"'*;|&]|$)"
    r"|~/(?=\s|[\"'*;|&]|$)"                                 # "~/"
    r"|~(?=\s|[\"'*;|&]|$)"                                  # "~"
    r"|\.\.(?=[\\/\s\"'*;|&]|$)"                             # ".." / "../"
    r"|\*(?=\s|[\"'*;|&]|$)"                                 # bare "*"
    r")"
)

BLOCK_RULES: list[Rule] = [
    Rule(
        "disk-format",
        "block",
        "디스크·볼륨 포맷 또는 파티션 초기화 명령입니다.",
        re.compile(
            r"\b(?:format-volume|clear-disk|initialize-disk|diskpart|mkfs(?:\.[a-z0-9]+)?"
            r"|wipefs|sfdisk|fdisk|parted)\b"
            r"|\bformat(?:\.com)?\s+[a-z]:"
        ),
    ),
    Rule(
        "block-device-write",
        "block",
        "블록 장치(/dev/sdX, /dev/nvmeX 등)에 직접 쓰는 명령입니다.",
        re.compile(r"\bdd\b[^\n]*\bof=/dev/(?:sd|nvme|hd|mmcblk|disk|vd|loop|xvd)[a-z0-9]*"),
    ),
    Rule(
        "recursive-delete-dangerous-target",
        "block",
        "재귀 강제 삭제 대상이 시스템 루트·드라이브·홈·시스템 폴더·상위 폴더·와일드카드입니다.",
        _RECURSIVE_DELETE,
        _DANGEROUS_TARGET,
    ),
    Rule(
        "registry-tamper",
        "block",
        "레지스트리 삭제·추가·보안 정책 변조 명령입니다.",
        re.compile(
            r"\breg(?:\.exe)?\s+(?:delete|add|import|restore)\b"
            r"|\b(?:remove-item|remove-itemproperty|new-itemproperty|set-itemproperty|new-item)\b"
            r"[^\n]*\b(?:hklm:|hkcu:|hkcr:|hku:|hkcc:|registry::|hkey_)"
        ),
    ),
    Rule(
        "defender-firewall-tamper",
        "block",
        "백신·방화벽·보안 서비스 무력화 시도입니다.",
        re.compile(
            r"\bset-mppreference\b[^\n]*-disable"
            r"|\badd-mppreference\b[^\n]*-exclusion"
            r"|\bset-mppreference\b[^\n]*-exclusion"
            r"|\bmpcmdrun(?:\.exe)?\b[^\n]*-removedefinitions"
            r"|netsh\s+advfirewall\s+set\b[^\n]*state\s+off"
            r"|\bset-netfirewallprofile\b[^\n]*-enabled[^\n]*(?:\$?false|\b0\b|\bno\b)"
            r"|\bsc(?:\.exe)?\s+(?:delete|stop|config)\s+(?:windefend|mpssvc|wscsvc|sense)\b"
            r"|\bstop-service\b[^\n]*\b(?:windefend|mpssvc|wscsvc|sense)\b"
            r"|\bset-service\b[^\n]*\b(?:windefend|mpssvc)\b[^\n]*-startuptype\s+disabled"
        ),
    ),
    Rule(
        "invoke-expression",
        "block",
        "Invoke-Expression(iex)는 문자열을 코드로 실행하는 통로라 차단합니다.",
        re.compile(r"(?:^|[\s;(|&])(?:iex|invoke-expression)(?=[\s;(|&]|$)"),
    ),
    Rule(
        "remote-pipe-to-shell",
        "block",
        "원격에서 내려받은 내용을 셸/인터프리터로 바로 파이프 실행하는 명령입니다.",
        re.compile(
            r"\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?"
            r"(?:iex|invoke-expression|pwsh|powershell(?:\.exe)?|bash|sh|zsh|dash|python3?|node|cmd(?:\.exe)?)\b"
            r"|\b(?:bash|sh|zsh|dash)\s+<\(\s*(?:curl|wget)\b"
            r"|\bdownloadstring\s*\("
            r"|\bnew-object\b[^\n]*\b(?:system\.)?net\.webclient\b"
            r"|\bwebclient\]\b[^\n]*\bdownload"
        ),
    ),
    Rule(
        "encoded-or-hidden-exec",
        "block",
        "인코딩/난독화 명령(-EncodedCommand, FromBase64String) 또는 파일리스 실행 도구입니다.",
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\b"
            r"|\bfrombase64string\b"
            r"|\bcertutil(?:\.exe)?\b[^\n]*-(?:urlcache|decode)"
            r"|\bbitsadmin(?:\.exe)?\b[^\n]*/transfer"
            r"|\bmshta(?:\.exe)?\b"
            r"|\bregsvr32(?:\.exe)?\b[^\n]*/s\b[^\n]*https?:"
            r"|\bwmic(?:\.exe)?\b[^\n]*\bprocess\s+call\s+create\b"
        ),
    ),
    Rule(
        "credential-access",
        "block",
        "SSH 키·브라우저 비밀번호·자격 증명 저장소 접근 명령입니다.",
        re.compile(
            r"\bid_(?:rsa|ed25519|ecdsa)\b"
            r"|\.ssh[\\/]"
            r"|\blogin data\b"
            r"|\blogins\.json\b"
            r"|\bkey4\.db\b"
            r"|\bcookies\.sqlite\b"
            r"|\bntds\.dit\b"
            r"|\bcmdkey(?:\.exe)?\s+/list\b"
            r"|\bvaultcmd(?:\.exe)?\b"
            r"|\breg(?:\.exe)?\s+save\b[^\n]*\b(?:sam|system|security)\b"
            r"|\bmimikatz\b"
            r"|\bprocdump\b[^\n]*lsass"
            r"|\bsecretsdump\b"
            r"|\bhkey_local_machine\\sam\b"
        ),
    ),
    Rule(
        "persistence",
        "block",
        "자동 실행·서비스·예약 작업·셸 프로필 등 지속성 등록 명령입니다.",
        re.compile(
            r"\bschtasks(?:\.exe)?\s+/create\b"
            r"|\bregister-scheduledtask\b"
            r"|\bnew-service\b"
            r"|\bsc(?:\.exe)?\s+create\b"
            r"|\breg(?:\.exe)?\s+add\b[^\n]*\\run\b"
            r"|\bnew-itemproperty\b[^\n]*\\run\b"
            r"|\bcrontab\b"
            r"|\bsystemctl\s+(?:enable|link)\b"
            r"|(?:>>?|set-content|add-content|out-file)[^\n]*(?:\.bashrc|\.zshrc|\.bash_profile|\.profile)\b"
            r"|\b(?:copy-item|copy|cp)\b[^\n]*(?:startup|시작\s*프로그램)"
        ),
    ),
    Rule(
        "system-power-or-account",
        "block",
        "시스템 종료·재부팅·부팅 설정·계정/권한 변경 명령입니다.",
        re.compile(
            r"\b(?:shutdown|reboot|halt|poweroff)\b"
            r"|\bstop-computer\b"
            r"|\brestart-computer\b"
            r"|\bbcdedit(?:\.exe)?\b"
            r"|\bnet(?:\.exe)?\s+user\b[^\n]*(?:/add|/delete|/active)"
            r"|\bnet(?:\.exe)?\s+localgroup\b"
            r"|\badd-localgroupmember\b"
            r"|\bnew-localuser\b"
            r"|\benable-psremoting\b"
            r"|\bvssadmin\b[^\n]*delete"
            r"|\bwevtutil\b[^\n]*\scl\b"
        ),
    ),
    Rule(
        "acl-or-ownership-destruction",
        "block",
        "권한·소유자 일괄 변경 명령입니다.",
        re.compile(
            r"\bchmod\b[^\n]*(?:-r|--recursive)\b[^\n]*\s(?:777|000|a\+rwx)\s+/"
            r"|\btakeown(?:\.exe)?\b[^\n]*(?:/r|/f)"
            r"|\bicacls(?:\.exe)?\b[^\n]*/grant[^\n]*(?:everyone|\*s-1-1-0)"
            r"|\bset-acl\b[^\n]*(?:everyone|builtin\\users)"
        ),
    ),
    Rule(
        "fork-bomb",
        "block",
        "포크 폭탄 패턴입니다.",
        re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:|%0\s*\|\s*%0"),
    ),
    Rule(
        "raw-output-wipe",
        "block",
        "디스크/파일을 덮어써 지우는 명령입니다.",
        re.compile(
            r"\bcipher(?:\.exe)?\b[^\n]*/w"
            r"|\bshred\b"
            r"|\bsrm\b"
            r"|\bdd\b[^\n]*\bif=/dev/(?:zero|urandom|random)\b"
        ),
    ),
]

WARN_RULES: list[Rule] = [
    Rule(
        "execution-policy-bypass",
        "warn",
        "ExecutionPolicy 우회 플래그가 포함되어 있습니다.",
        re.compile(r"(?:^|\s)(?:-|/)executionpolicy\s+bypass\b|(?:^|\s)-ep\s+bypass\b"),
    ),
    Rule(
        "network-fetch",
        "warn",
        "네트워크에서 파일을 내려받는 명령이 포함되어 있습니다.",
        re.compile(r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b"),
    ),
    Rule(
        "package-install",
        "warn",
        "패키지 설치 명령이 포함되어 있습니다.",
        re.compile(
            r"\b(?:pip|pip3|npm|pnpm|yarn|winget|choco|apt|apt-get|brew|scoop)\b\s+"
            r"(?:[a-z-]+\s+)*(?:install|add)\b"
        ),
    ),
    Rule(
        "privilege-escalation",
        "warn",
        "관리자 권한 요청이 포함되어 있습니다.",
        re.compile(r"\bsudo\b|\brunas\b|\bstart-process\b[^\n]*-verb\s+runas\b"),
    ),
    Rule(
        "force-push",
        "warn",
        "원격 브랜치 강제 푸시가 포함되어 있습니다.",
        re.compile(r"\bgit\b[^\n]*\bpush\b[^\n]*(?:--force(?:-with-lease)?\b|\s-f\b)"),
    ),
    Rule(
        "recursive-delete",
        "warn",
        "재귀 삭제 명령이 포함되어 있습니다(대상 경로를 꼭 확인하세요).",
        _RECURSIVE_DELETE,
    ),
    Rule(
        "inline-credentials",
        "warn",
        "명령 안에 URL 자격 증명(아이디:비밀번호@)이 들어 있습니다.",
        re.compile(r"https?://[^/\s:@]+:[^/\s@]+@"),
    ),
]

ALL_RULES: list[Rule] = BLOCK_RULES + WARN_RULES


# --------------------------------------------------------------------------- #
# Command checking
# --------------------------------------------------------------------------- #
def check_command(command: Any) -> dict:
    """Return a verdict dict for one command string."""
    if not isinstance(command, str):
        return {
            "verdict": "block",
            "findings": [Finding("invalid-command", "block", "명령이 문자열이 아닙니다.").to_dict()],
            "normalized": "",
        }
    raw = command
    result: dict = {"verdict": "allow", "findings": [], "normalized": ""}

    if len(raw) > MAX_COMMAND_LEN:
        result["findings"].append(
            Finding("command-too-long", "block", f"명령이 너무 깁니다({len(raw)}자 > {MAX_COMMAND_LEN}자).").to_dict()
        )
    if not raw.strip():
        result["findings"].append(Finding("empty-command", "block", "빈 명령입니다.").to_dict())
    if any(ord(c) < 0x20 and c not in ("\n", "\r", "\t") for c in raw):
        result["findings"].append(
            Finding("control-chars", "block", "명령에 제어 문자가 들어 있습니다.").to_dict()
        )

    norm = normalize_command(raw)
    result["normalized"] = norm[:400]

    for rule in ALL_RULES:
        m = rule.pattern.search(norm)
        if not m:
            continue
        if rule.target is not None and not rule.target.search(norm):
            continue
        excerpt = norm[max(0, m.start() - 12): m.end() + 12][:120]
        result["findings"].append(Finding(rule.rule_id, rule.severity, rule.reason, excerpt).to_dict())

    if any(f["severity"] == "block" for f in result["findings"]):
        result["verdict"] = "block"
    return result


def has_block(findings: list[dict]) -> bool:
    return any(f.get("severity") == "block" for f in findings)


# --------------------------------------------------------------------------- #
# URL validation
# --------------------------------------------------------------------------- #
_SCP_LIKE = re.compile(r"^[a-z0-9][a-z0-9._-]*@([a-z0-9.-]+\.[a-z]{2,}):([^\s]+)$")
_HOSTNAME = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")
_FORBIDDEN_URL_CHARS = re.compile(r"[\s\"'`(){}<>|;&\\]")


def _host_is_private(host: str) -> bool:
    low = host.lower()
    if low in ("localhost",) or low.endswith(".local") or low.endswith(".internal") or low.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(low.strip("[]"))
    except ValueError:
        return False
    return bool(
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified
    )


def validate_repo_url(url: Any) -> tuple[bool, str]:
    """Return (ok, reason). Only HTTPS and scp-like git@host:path are accepted."""
    if not isinstance(url, str):
        return False, "저장소 URL이 문자열이 아닙니다."
    u = url.strip()
    if not u:
        return False, "빈 URL입니다."
    if len(u) > MAX_URL_LEN:
        return False, f"URL이 너무 깁니다({len(u)}자 > {MAX_URL_LEN}자)."
    if any(ord(c) < 0x20 for c in u):
        return False, "URL에 제어 문자가 있습니다."
    if _FORBIDDEN_URL_CHARS.search(u):
        return False, "URL에 공백 또는 셸 메타문자가 있습니다."
    low = u.lower()
    if low.startswith("-"):
        return False, "옵션 주입 형태의 URL은 허용하지 않습니다."
    if "::" in low or low.startswith("ext:") or low.startswith("fd:"):
        return False, "git ext::/fd:: 트랜스포트(로컬 명령 실행)는 차단합니다."
    if (
        low.startswith("file:")
        or low.startswith("/")
        or low.startswith("./")
        or low.startswith("../")
        or low.startswith("~")
        or re.match(r"^[a-z]:[\\/]", low)
    ):
        return False, "로컬 경로는 허용하지 않습니다(원격 URL만 가능)."

    if "://" not in u:
        m = _SCP_LIKE.match(low)
        if not m:
            return False, "허용되지 않는 형식입니다(https://... 또는 git@host:owner/repo)."
        host, path = m.group(1), m.group(2)
        if _host_is_private(host):
            return False, "로컬/사설 호스트는 허용하지 않습니다."
        if not _HOSTNAME.match(host):
            return False, "호스트 형식이 올바르지 않습니다."
        if not re.match(r"^[a-z0-9._-]+/[a-z0-9._/-]+$", path):
            return False, "저장소 경로 형식이 올바르지 않습니다."
        return True, ""

    parsed = urlparse(u)
    try:
        _ = parsed.port
    except ValueError:
        return False, "포트 형식이 올바르지 않습니다."
    scheme = parsed.scheme.lower()
    if scheme == "http":
        return False, "평문 HTTP는 허용하지 않습니다(HTTPS만 가능)."
    if scheme not in ("https", "ssh"):
        return False, f"허용되지 않는 스킴입니다: {scheme or '(없음)'}"
    if parsed.password:
        return False, "URL에 비밀번호를 넣지 마세요."
    if parsed.username and not (scheme == "ssh" and parsed.username == "git"):
        return False, "URL에 자격 증명(사용자 정보)을 넣지 마세요."
    host = (parsed.hostname or "").lower()
    if not host:
        return False, "호스트가 없습니다."
    if _host_is_private(host):
        return False, "로컬/사설 호스트는 허용하지 않습니다."
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if not is_ip and not _HOSTNAME.match(host):
        return False, "호스트 형식이 올바르지 않습니다."
    path = parsed.path.strip("/")
    if not path:
        return False, "저장소 경로가 없습니다."
    if scheme == "https" and not re.match(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+$", path):
        return False, "저장소 경로 형식이 올바르지 않습니다(owner/repo)."
    return True, ""


def repo_dir_name(url: str) -> str:
    """Derive a safe folder name from a repository URL."""
    u = url.strip().rstrip("/")
    if "://" in u:
        path = urlparse(u).path
    elif ":" in u:
        path = u.split(":", 1)[1]
    else:
        path = u
    name = path.rstrip("/").split("/")[-1]
    if name.endswith(".git"):
        name = name[:-4]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip(".")
    if not name or name in (".", ".."):
        name = "repo"
    return name[:80]


# --------------------------------------------------------------------------- #
# Job file validation
# --------------------------------------------------------------------------- #
def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _validate_rel_path(value: Any, base: Path, what: str) -> tuple[Optional[Path], Optional[str]]:
    if not isinstance(value, str) or not value.strip():
        return None, f"{what}: 비어 있지 않은 상대 경로 문자열이어야 합니다."
    if "\x00" in value:
        return None, f"{what}: NUL 문자가 있습니다."
    if value.startswith("~") or value.startswith("/") or value.startswith("\\") or re.match(r"^[A-Za-z]:", value):
        return None, f"{what}: 절대 경로·홈 경로는 허용하지 않습니다({value})."
    base_resolved = base.resolve()
    resolved = (base_resolved / value).resolve()
    if not _is_within(resolved, base_resolved):
        return None, f"{what}: 작업 폴더 밖으로 벗어납니다({value})."
    return resolved, None


def validate_job_data(data: Any, base_dir: Path) -> dict:
    """Validate a parsed job file. Returns a report dict (always JSON-serialisable)."""
    base_dir = base_dir.resolve()
    blocked: list[dict] = []
    warnings: list[dict] = []
    plan_jobs: list[dict] = []

    def add_block(index: Optional[int], name: str, rule: str, reason: str) -> None:
        blocked.append({"index": index, "job": name, "rule": rule, "reason": reason})

    def add_warn(index: Optional[int], name: str, rule: str, reason: str) -> None:
        warnings.append({"index": index, "job": name, "rule": rule, "reason": reason})

    if not isinstance(data, dict):
        add_block(None, "-", "invalid-job-file", "최상위는 JSON 객체여야 합니다.")
        return _report(base_dir, None, plan_jobs, blocked, warnings)

    version = data.get("version", 1)
    if version != 1:
        add_block(None, "-", "invalid-version", f"지원하지 않는 version={version!r} (지원: 1)")

    defaults_raw = data.get("defaults", {})
    if defaults_raw is None:
        defaults_raw = {}
    if not isinstance(defaults_raw, dict):
        add_block(None, "-", "invalid-defaults", "defaults는 JSON 객체여야 합니다.")
        defaults_raw = {}

    defaults = {
        "shell": defaults_raw.get("shell", "auto"),
        "timeoutSec": defaults_raw.get("timeoutSec", DEFAULT_TIMEOUT_SEC),
        "continueOnError": defaults_raw.get("continueOnError", False),
        "depth": defaults_raw.get("depth", 1),
        "dest": defaults_raw.get("dest", "repos"),
    }
    if defaults["shell"] not in ALLOWED_SHELLS:
        add_block(None, "-", "invalid-defaults", f"defaults.shell 값이 올바르지 않습니다: {defaults['shell']!r}")
    if not _is_int(defaults["timeoutSec"]) or not (MIN_TIMEOUT_SEC <= defaults["timeoutSec"] <= MAX_TIMEOUT_SEC):
        add_block(None, "-", "invalid-defaults", f"defaults.timeoutSec은 {MIN_TIMEOUT_SEC}~{MAX_TIMEOUT_SEC} 정수여야 합니다.")
    if not isinstance(defaults["continueOnError"], bool):
        add_block(None, "-", "invalid-defaults", "defaults.continueOnError는 true/false여야 합니다.")
    if not _is_int(defaults["depth"]) or not (1 <= defaults["depth"] <= MAX_DEPTH):
        add_block(None, "-", "invalid-defaults", f"defaults.depth는 1~{MAX_DEPTH} 정수여야 합니다.")
    if not isinstance(defaults["dest"], str) or not defaults["dest"].strip():
        add_block(None, "-", "invalid-defaults", "defaults.dest는 비어 있지 않은 상대 경로여야 합니다.")

    working_dir = data.get("workingDir", ".")
    ws_root, err = _validate_rel_path(working_dir, base_dir, "workingDir")
    if err:
        add_block(None, "-", "invalid-working-dir", err)
        ws_root = base_dir
    assert ws_root is not None

    jobs = data.get("jobs")
    if not isinstance(jobs, list) or not jobs:
        add_block(None, "-", "invalid-jobs", "jobs는 1개 이상의 작업이 담긴 배열이어야 합니다.")
        return _report(base_dir, ws_root, plan_jobs, blocked, warnings)
    if len(jobs) > MAX_JOBS:
        add_block(None, "-", "too-many-jobs", f"작업이 너무 많습니다({len(jobs)}개 > {MAX_JOBS}개).")
        return _report(base_dir, ws_root, plan_jobs, blocked, warnings)

    for idx, job in enumerate(jobs):
        label = f"jobs[{idx}]"
        if not isinstance(job, dict):
            add_block(idx, label, "invalid-job", "작업은 JSON 객체여야 합니다.")
            continue
        jtype = job.get("type", "exec")
        name = job.get("name", f"job-{idx + 1}")
        if not isinstance(name, str) or not name.strip():
            add_block(idx, label, "invalid-job", "name은 비어 있지 않은 문자열이어야 합니다.")
            name = f"job-{idx + 1}"
        label = f"{name} (#{idx + 1})"

        if jtype not in ALLOWED_JOB_TYPES:
            add_block(idx, label, "invalid-job", f"알 수 없는 type={jtype!r} (허용: exec, clone)")
            continue

        coe = job.get("continueOnError", defaults["continueOnError"])
        if not isinstance(coe, bool):
            add_block(idx, label, "invalid-job", "continueOnError는 true/false여야 합니다.")
            coe = bool(coe)

        if jtype == "exec":
            command = job.get("command")
            if not isinstance(command, str) or not command.strip():
                add_block(idx, label, "invalid-job", "exec 작업에는 비어 있지 않은 command 문자열이 필요합니다.")
                continue
            shell = job.get("shell", defaults["shell"])
            if shell not in ALLOWED_SHELLS:
                add_block(idx, label, "invalid-shell", f"허용되지 않는 shell: {shell!r} (허용: {', '.join(ALLOWED_SHELLS)})")
            timeout = job.get("timeoutSec", defaults["timeoutSec"])
            if not _is_int(timeout) or not (MIN_TIMEOUT_SEC <= timeout <= MAX_TIMEOUT_SEC):
                add_block(idx, label, "invalid-timeout", f"timeoutSec은 {MIN_TIMEOUT_SEC}~{MAX_TIMEOUT_SEC} 정수여야 합니다.")
                timeout = DEFAULT_TIMEOUT_SEC
            cwd_raw = job.get("cwd", ".")
            cwd_path, cwd_err = _validate_rel_path(cwd_raw, ws_root, f"{label} cwd")
            if cwd_err:
                add_block(idx, label, "invalid-cwd", cwd_err)
                continue
            verdict = check_command(command)
            for f in verdict["findings"]:
                if f["severity"] == "block":
                    add_block(idx, label, f["rule"], f["reason"])
                else:
                    add_warn(idx, label, f["rule"], f["reason"])
            plan_jobs.append(
                {
                    "index": idx,
                    "name": name,
                    "type": "exec",
                    "shell": shell,
                    "command": command,
                    "cwd": str(cwd_raw),
                    "cwdAbs": str(cwd_path),
                    "timeoutSec": timeout,
                    "continueOnError": coe,
                    "verdict": verdict["verdict"],
                }
            )
        else:  # clone
            repos = job.get("repos")
            if not isinstance(repos, list) or not repos:
                add_block(idx, label, "invalid-job", "clone 작업에는 1개 이상의 repos 배열이 필요합니다.")
                continue
            if len(repos) > MAX_REPOS_PER_JOB:
                add_block(idx, label, "too-many-repos", f"저장소가 너무 많습니다({len(repos)}개 > {MAX_REPOS_PER_JOB}개).")
                continue
            depth = job.get("depth", defaults["depth"])
            if not _is_int(depth) or not (1 <= depth <= MAX_DEPTH):
                add_block(idx, label, "invalid-depth", f"depth는 1~{MAX_DEPTH} 정수여야 합니다.")
                depth = 1
            dest_raw = job.get("dest", defaults["dest"])
            dest_path, dest_err = _validate_rel_path(dest_raw, ws_root, f"{label} dest")
            if dest_err:
                add_block(idx, label, "invalid-dest", dest_err)
                continue
            ok_repos: list[dict] = []
            for r_i, url in enumerate(repos):
                ok, reason = validate_repo_url(url)
                if not ok:
                    add_block(idx, label, "invalid-repo-url", f"repos[{r_i}]: {reason} ({str(url)[:80]})")
                else:
                    u = url.strip()
                    ok_repos.append({"url": u, "dir": repo_dir_name(u)})
            plan_jobs.append(
                {
                    "index": idx,
                    "name": name,
                    "type": "clone",
                    "depth": depth,
                    "dest": str(dest_raw),
                    "destAbs": str(dest_path),
                    "repos": ok_repos,
                    "continueOnError": coe,
                    "verdict": "block" if any(b["index"] == idx for b in blocked) else "allow",
                }
            )

    # duplicate repo names within a clone job → warn
    for pj in plan_jobs:
        if pj["type"] == "clone":
            seen: dict[str, str] = {}
            for r in pj["repos"]:
                d = r["dir"].lower()
                if d in seen:
                    add_warn(pj["index"], pj["name"], "duplicate-repo-name",
                             f"같은 폴더 이름({r['dir']})을 쓰는 저장소가 둘 이상이라 뒤의 것은 건너뜁니다.")
                else:
                    seen[d] = r["url"]

    return _report(base_dir, ws_root, plan_jobs, blocked, warnings)


def _report(base_dir: Path, ws_root: Optional[Path], plan_jobs: list[dict], blocked: list[dict], warnings: list[dict]) -> dict:
    if ws_root is None:
        ws_root = base_dir
    counts = {"total": len(plan_jobs), "exec": 0, "clone": 0, "repos": 0}
    for pj in plan_jobs:
        counts[pj["type"]] = counts.get(pj["type"], 0) + 1
        if pj["type"] == "clone":
            counts["repos"] += len(pj["repos"])
    return {
        "version": VERSION,
        "ok": len(blocked) == 0,
        "baseDir": str(base_dir),
        "workspaceRoot": str(ws_root),
        "jobs": plan_jobs,
        "blocked": blocked,
        "warnings": warnings,
        "summary": {**counts, "blocked": len(blocked), "warnings": len(warnings)},
        "isolationNotice": ISOLATION_NOTICE,
        "isolationNoticeEn": ISOLATION_NOTICE_EN,
    }


def format_plan(report: dict) -> str:
    """Human-readable plan text (Korean)."""
    s = report["summary"]
    lines = [
        f"=== ps-agent-runner guard v{VERSION} · 검증 리포트 ===",
        ISOLATION_NOTICE,
        f"작업 폴더: {report['workspaceRoot']}",
        f"작업 {s['total']}개 (exec {s['exec']} · clone {s['clone']} · 저장소 {s['repos']}개)"
        f" | 차단 {s['blocked']} · 경고 {s['warnings']}",
        "",
    ]
    for pj in report["jobs"]:
        mark = "BLOCK" if pj.get("verdict") == "block" else "OK   "
        if pj["type"] == "exec":
            lines.append(f"[{mark}] #{pj['index'] + 1} exec · {pj['name']}")
            lines.append(f"          shell={pj['shell']}  timeout={pj['timeoutSec']}s  cwd={pj['cwd']}")
            preview = pj["command"].replace("\r", "").replace("\n", " ⏎ ")
            if len(preview) > 160:
                preview = preview[:157] + "..."
            lines.append(f"          $ {preview}")
        else:
            lines.append(f"[{mark}] #{pj['index'] + 1} clone · {pj['name']}")
            lines.append(f"          depth={pj['depth']}  dest={pj['dest']}  저장소 {len(pj['repos'])}개")
            for r in pj["repos"]:
                lines.append(f"          - {r['url']}  ->  {r['dir']}")
        lines.append("")
    if report["blocked"]:
        lines.append("⛔ 차단된 항목 (실행 전에 반드시 수정·제거하세요):")
        for b in report["blocked"]:
            lines.append(f"   - {b['job']}: [{b['rule']}] {b['reason']}")
        lines.append("")
    if report["warnings"]:
        lines.append("⚠️ 경고 (실행은 가능하나 확인 권장):")
        for w in report["warnings"]:
            lines.append(f"   - {w['job']}: [{w['rule']}] {w['reason']}")
        lines.append("")
    if report["ok"]:
        lines.append("✅ 검증 통과: 차단된 항목이 없습니다.")
    else:
        lines.append("❌ 검증 실패: 차단된 항목이 있어 실행하지 않습니다.")
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# File helpers
# --------------------------------------------------------------------------- #
def _read_lines(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8-sig")
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        out.append(s)
    return out


def check_commands_list(commands: list[str]) -> dict:
    results = []
    for i, cmd in enumerate(commands):
        v = check_command(cmd)
        results.append({"index": i, "verdict": v["verdict"], "findings": v["findings"]})
    blocked = sum(1 for r in results if r["verdict"] == "block")
    warns = sum(1 for r in results for f in r["findings"] if f["severity"] == "warn")
    return {"ok": blocked == 0, "count": len(results), "blocked": blocked, "warnings": warns, "results": results}


def check_clone_list(urls: list[str]) -> dict:
    items = []
    for i, url in enumerate(urls):
        ok, reason = validate_repo_url(url)
        items.append({"index": i, "url": url, "ok": ok, "reason": reason, "dir": repo_dir_name(url) if ok else ""})
    bad = sum(1 for it in items if not it["ok"])
    return {"ok": bad == 0, "count": len(items), "invalid": bad, "items": items}


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:  # exit code 2 (same as "blocked")
        self.print_usage(sys.stderr)
        sys.stderr.write(f"{self.prog}: error: {message}\n")
        raise SystemExit(EXIT_BLOCKED)


def _build_parser() -> argparse.ArgumentParser:
    p = _Parser(
        prog="runner_guard.py",
        description="ps-agent-runner cross-platform validator",
        epilog=ISOLATION_NOTICE_EN,
    )
    sub = p.add_subparsers(dest="cmd")
    for name in ("check",):
        sp = sub.add_parser(name)
        sp.add_argument("--json", action="store_true")
        sp.add_argument("command", nargs=argparse.REMAINDER)
    sp = sub.add_parser("check-file")
    sp.add_argument("path")
    sp.add_argument("--json", action="store_true")
    sp = sub.add_parser("check-batch")
    sp.add_argument("path", help="JSON file containing an array of command strings")
    sp.add_argument("--json", action="store_true")
    sp = sub.add_parser("check-url")
    sp.add_argument("url")
    sp.add_argument("--json", action="store_true")
    sp = sub.add_parser("validate-clone-list")
    sp.add_argument("path")
    sp.add_argument("--json", action="store_true")
    sp = sub.add_parser("validate")
    sp.add_argument("path")
    sp.add_argument("--base", default=None)
    sp.add_argument("--json", action="store_true")
    sub.add_parser("version")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return EXIT_OK

    if args.cmd == "version":
        print(f"ps-agent-runner guard {VERSION}")
        return EXIT_OK

    if args.cmd == "check":
        cmd = " ".join(args.command).strip()
        if cmd.startswith("-- "):
            cmd = cmd[3:]
        v = check_command(cmd)
        if args.json:
            print(json.dumps({"command": cmd, **v}))
        else:
            tag = "BLOCK" if v["verdict"] == "block" else "ALLOW"
            print(f"[{tag}] {cmd}")
            for f in v["findings"]:
                print(f"  - ({f['severity']}) [{f['rule']}] {f['reason']}")
            print(f"※ {ISOLATION_NOTICE}")
        return EXIT_BLOCKED if v["verdict"] == "block" else EXIT_OK

    if args.cmd == "check-file":
        path = Path(args.path)
        if not path.is_file():
            sys.stderr.write(f"error: 파일을 찾을 수 없습니다: {path}\n")
            return EXIT_BLOCKED
        res = check_commands_list(_read_lines(path))
        if args.json:
            print(json.dumps(res))
        else:
            cmds = _read_lines(path)
            for r in res["results"]:
                tag = "BLOCK" if r["verdict"] == "block" else "OK"
                print(f"[{tag}] {cmds[r['index']][:140]}")
                for f in r["findings"]:
                    print(f"  - ({f['severity']}) [{f['rule']}] {f['reason']}")
            print(f"-- {res['count']}개 명령 · 차단 {res['blocked']} · 경고 {res['warnings']}")
            print(f"※ {ISOLATION_NOTICE}")
        return EXIT_OK if res["ok"] else EXIT_BLOCKED

    if args.cmd == "check-batch":
        path = Path(args.path)
        if not path.is_file():
            sys.stderr.write(f"error: 파일을 찾을 수 없습니다: {path}\n")
            return EXIT_BLOCKED
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            sys.stderr.write(f"error: JSON 파싱 실패: {exc}\n")
            return EXIT_BLOCKED
        if isinstance(data, str):
            data = [data]
        if not isinstance(data, list):
            sys.stderr.write("error: check-batch 입력은 문자열 배열이어야 합니다.\n")
            return EXIT_BLOCKED
        res = check_commands_list([c if isinstance(c, str) else "" for c in data])
        if args.json:
            print(json.dumps(res))
        else:
            for r in res["results"]:
                tag = "BLOCK" if r["verdict"] == "block" else "OK"
                print(f"[{tag}] #{r['index'] + 1}")
                for f in r["findings"]:
                    print(f"  - ({f['severity']}) [{f['rule']}] {f['reason']}")
            print(f"-- {res['count']}개 명령 · 차단 {res['blocked']} · 경고 {res['warnings']}")
            print(f"※ {ISOLATION_NOTICE}")
        return EXIT_OK if res["ok"] else EXIT_BLOCKED

    if args.cmd == "check-url":
        ok, reason = validate_repo_url(args.url)
        if args.json:
            print(json.dumps({"url": args.url, "ok": ok, "reason": reason, "dir": repo_dir_name(args.url) if ok else ""}))
        elif ok:
            print(f"[OK] {args.url}")
        else:
            print(f"[BLOCK] {args.url}\n  - {reason}")
        if not args.json:
            print(f"※ {ISOLATION_NOTICE}")
        return EXIT_OK if ok else EXIT_BLOCKED

    if args.cmd == "validate-clone-list":
        path = Path(args.path)
        if not path.is_file():
            sys.stderr.write(f"error: 파일을 찾을 수 없습니다: {path}\n")
            return EXIT_BLOCKED
        res = check_clone_list(_read_lines(path))
        if args.json:
            print(json.dumps(res))
        else:
            for it in res["items"]:
                if it["ok"]:
                    print(f"[OK] {it['url']}  ->  {it['dir']}")
                else:
                    print(f"[BLOCK] {it['url']}\n  - {it['reason']}")
            print(f"-- {res['count']}개 URL · 잘못됨 {res['invalid']}")
            print(f"※ {ISOLATION_NOTICE}")
        return EXIT_OK if res["ok"] else EXIT_BLOCKED

    if args.cmd == "validate":
        path = Path(args.path)
        if not path.is_file():
            sys.stderr.write(f"error: 파일을 찾을 수 없습니다: {path}\n")
            return EXIT_BLOCKED
        base = Path(args.base).resolve() if args.base else path.resolve().parent
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            err_report = _report(
                base,
                base,
                [],
                [{"index": None, "job": "-", "rule": "invalid-json", "reason": f"JSON 파싱 실패: {exc}"}],
                [],
            )
            if args.json:
                print(json.dumps(err_report))
            else:
                print(format_plan(err_report))
            return EXIT_BLOCKED
        report = validate_job_data(data, base)
        if args.json:
            print(json.dumps(report))
        else:
            print(format_plan(report))
        return EXIT_OK if report["ok"] else EXIT_BLOCKED

    parser.print_help()
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
