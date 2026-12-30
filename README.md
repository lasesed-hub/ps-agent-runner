# 🐙 ps-agent-runner

**⚠️ 경고 — 보안 · 오류 · 데이터 손실 책임 주의사항 (반드시 읽으세요)**

> **이 도구는 AI가 만든 배치 명령과 외부 Git 저장소의 코드를 자동으로 실행합니다.**
> **기본값은 안전한 `DRY-RUN`이지만, `-AcceptRisk`를 켜는 순간 명령은 당신의 계정 권한 그대로 실제로 실행됩니다.**
> - **격리 환경(VM · Windows Sandbox · 일회용 폴더/PC)에서만 `-AcceptRisk`를 사용하세요.** 평소 쓰는 메인 PC·회사 PC·중요 자료가 있는 계정에서 실행하지 마세요.
> - **`runner_guard.py`의 위험 명령 차단은 정규식 기반 "안전망"이지 샌드박스가 아닙니다.** 검사 목록에 없는 위험한 명령, 정상 명령으로 위장한 공격, 클론한 저장소 안의 악성 코드(예: `npm install`의 postinstall 스크립트, `make`, 테스트 코드)는 막지 못합니다.
> - **이 도구는 실행되는 프로그램의 실제 파일 시스템 접근 권한을 OS 수준에서 강제로 제한하지 못합니다.** 격리 환경 확인(`Test-IsolatedEnvironment`·`-Isolated`)과 작업 폴더·명령 블록리스트 검사는 **프로그램 레벨의 사전 검사**일 뿐, 커널·컨테이너·VM 수준의 권한 격리가 아닙니다. **회사 PC·운영 환경 보호 수단으로 신뢰하지 마세요. 실제 격리는 별도 VM / Windows Sandbox / 컨테이너가 필수입니다.**
> - **외부 저장소(Git)는 신뢰할 수 있는 곳만 클론하세요.** 클론 자체(`--depth 1`)는 다운로드일 뿐이지만, 뒤따르는 실행 작업이 그 코드를 돌릴 수 있습니다.
> - **이 소프트웨어는 "있는 그대로(AS IS)" 제공되며, 사용으로 인한 데이터 손실 · 계정 잠김 · 보안 사고 · 제3자 피해 · 기타 모든 직간접 손해에 대해 제작자와 기여자는 어떠한 책임도 지지 않습니다(MIT License).**
> - 실행 전에는 **항상 DRY-RUN 계획을 먼저 읽고**, 로그(`.runner-logs/`)와 결과를 직접 확인하세요.

**WARNING — Security, error and data-loss disclaimer (read first)**

> **This tool executes batch commands and code from external Git repositories.**
> The default mode is a safe **DRY-RUN**; turning on `-AcceptRisk` runs commands with **your full user privileges**.
> Use `-AcceptRisk` **only inside an isolated environment** (a VM, Windows Sandbox, or a throwaway folder/machine) — never on your main PC or a work PC holding important data.
> The dangerous-command blocklist in `runner_guard.py` is a **regex-based safety net, not a sandbox**: it cannot stop unknown dangerous commands, obfuscated attacks, or malicious code inside cloned repositories (postinstall scripts, Makefiles, test code, …).
> **This tool does NOT enforce OS-level file system access permissions on the programs it runs.** The isolation check (`Test-IsolatedEnvironment`, `-Isolated`) and workspace/command blocklist checks are **program-level pre-checks**, not kernel/container/VM permission isolation. **Do not rely on it to protect a work PC or production environment. Real isolation requires a separate VM / Windows Sandbox / container.**
> Clone only repositories you trust. **This software is provided "AS IS", without warranty of any kind; the authors accept no liability for data loss, account lockouts, security incidents or any other direct or indirect damages (MIT License).**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PowerShell 5.1+ / 7+](https://img.shields.io/badge/PowerShell-5.1%2B%20%7C%207%2B-5391FE?logo=powershell&logoColor=white)](#-기술-스택)
[![Python 3.8+ (optional guard)](https://img.shields.io/badge/Python-3.8%2B%20guard-3776AB?logo=python&logoColor=white)](#-기술-스택)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#-기술-스택)
[![Tests: 87 passing](https://img.shields.io/badge/tests-87%20passing-success.svg)](#-테스트)

*Zero-dependency guarded batch runner for isolated environments: dry-run by default, dangerous commands always blocked, fast shallow `git clone`.*

**핵심 3줄 · Key features**
- 기본값은 DRY-RUN — 검증 리포트(계획)만 출력하고 아무것도 실행하지 않음
- 위험 명령(포맷·시스템 루트 삭제·`iex`·원격 파이프 등)은 `-AcceptRisk`여도 항상 차단
- `-AcceptRisk`는 격리 환경(VM · Windows Sandbox · `-Isolated` 확인)에서만 실행 + 고속 `--depth 1` 일괄 클론

**복붙 퀵스타트 · Quick start (30초)**
```powershell
git clone https://github.com/lasesed-hub/ps-agent-runner.git && cd ps-agent-runner
pwsh ./ps_agent_runner.ps1 examples/jobs.sample.json   # DRY-RUN (아무것도 실행 안 함)
python3 -m unittest discover -s tests                   # 87 tests
```

---

## 한눈에 보기 (한국어)

**ps-agent-runner**는 "AI가 짜 준 배치 작업을 격리 환경에서 빠르게 돌리고 싶다"는 요구를 위한 **무의존성 배치 실행기**입니다.
PowerShell 5.1+/7+ 스크립트 하나(`ps_agent_runner.ps1`)와, 크로스 플랫폼 위험 명령 검증기(`runner_guard.py`, Python 3.8+ 표준 라이브러리만 사용)로 이루어져 있습니다.

- ⚡ **고속 Git 일괄 클론**: `--depth 1`(기본)·`--no-tags`로 저장소를 얕게 빠르게 클론. `-CloneList repos.txt` 한 줄로 여러 저장소를 한 번에 받습니다.
- 🧾 **JSON 작업 파일(jobs.json)**: `clone` 작업과 `exec` 작업(셸·타임아웃·작업 폴더·실패 시 계속 여부)을 순서대로 실행.
- 🛡️ **기본값은 DRY-RUN**: 아무 플래그 없이 실행하면 **검증 리포트(계획)**만 출력하고 아무것도 실행하지 않습니다.
- 🚫 **위험 명령 항상 차단**: 포맷, 시스템 루트 재귀 삭제, 레지스트리·백신·방화벽 변조, `iex`, 원격 파이프 실행, 인코딩 명령, 자격 증명 접근, 지속성 등록 등은 `-AcceptRisk`를 켜도 **차단**됩니다.
- 🔐 **무확인 실행 모드 `-AcceptRisk`**: 사용자가 **명시적으로** 켜고, **격리 환경(VM / Windows Sandbox 자동 감지 또는 `-Isolated` 확인)**일 때만 실제로 실행합니다.
- 📦 **Windows Sandbox 템플릿 동봉**: `sandbox/ai-runner.wsb` 더블클릭 → 일회용 격리 VM에서 샘플 작업이 자동 검증·실행됩니다.
- ⏱️ **타임아웃·로그·cwd 격리**: 각 명령은 작업 폴더 밖으로 벗어날 수 없고(경로 검증), 시간 초과 시 하위 프로세스 트리를 종료하고, 모든 출력을 `.runner-logs/`에 기록합니다.
- 🧪 **테스트**: `python3 -m unittest` — 가드 규칙·URL·작업 검증·CLI·정적 검사 전체 통과.

### At a glance (English)

**ps-agent-runner** is a zero-dependency **guarded batch runner** for isolated environments: a single PowerShell script (`ps_agent_runner.ps1`, PS 5.1+/7+, Windows/macOS/Linux) plus a cross-platform validator (`runner_guard.py`, Python 3.8+, stdlib only).
It runs a JSON job list of `clone` (shallow `git clone --depth 1 --no-tags`) and `exec` steps. **Nothing runs by default** — without `-AcceptRisk` you only get a validated plan. Dangerous commands (disk format, recursive delete of system roots, registry/AV/firewall tampering, `iex`, remote pipe-to-shell, encoded commands, credential access, persistence, …) are **always blocked**, even with `-AcceptRisk`. `-AcceptRisk` additionally requires an isolated environment (auto-detected VM / Windows Sandbox, or an explicit `-Isolated` confirmation). A ready-made `sandbox/ai-runner.wsb` template is included.

---

## 🤔 왜 필요한가요?

AI에게 "이 저장소들 클론해서 테스트까지 한 번에 돌려 줘"라고 하면 편합니다. 그런데 그 명령을 **검토 없이 내 PC에서 그대로** 실행하면:

- `Remove-Item -Recurse -Force C:\` 한 줄로 작업 폴더가 아니라 드라이브가 날아가고,
- `irm https://…/install.ps1 | iex` 같은 원격 스크립트가 그대로 실행되며,
- 클론한 낯선 저장소의 설치 스크립트가 내 계정 권한으로 돌아갑니다.

그래서 ps-agent-runner는 **"빠른 실행"은 유지하되, 위험한 것은 실행 전에 멈추고, 실제 실행은 격리 환경에서만** 하도록 설계했습니다.

| 상황 | 다른 도구/스크립트 | ps-agent-runner |
|---|---|---|
| 아무 플래그 없이 실행 | 바로 실행됨 | **DRY-RUN**: 검증 리포트만 출력 |
| `rm -rf /`, `format c:` 포함 | 그대로 실행 | **차단**(종료 코드 2), 실행 안 함 |
| `-AcceptRisk` | — | 격리 환경(VM/Sandbox 감지 또는 `-Isolated`) 없으면 **거부**(코드 4) |
| 작업 폴더 밖 경로(`../`, `C:\Windows`) | 허용 | **거부**(경로 검증) |
| 외부 저장소 클론 | 전체 이력 | `--depth 1 --no-tags`로 빠르게 |

---

## 🔧 기술 스택

| 구성요소 | 요구 사항 | 비고 |
|---|---|---|
| `ps_agent_runner.ps1` | **PowerShell 5.1+ 또는 PowerShell 7+** (Windows/macOS/Linux) | 외부 모듈 없음. Windows Sandbox의 기본 `powershell.exe`(5.1)에서도 동작 |
| `runner_guard.py` | **Python 3.8+** (선택) | 표준 라이브러리만 사용. 없으면 PowerShell 내장 축약 규칙으로 동작(아래 한계 참고) |
| `git` | 저장소 클론 시 필요 | 시스템 설치 git 사용 |
| `sandbox/ai-runner.wsb` | Windows 10/11 Pro/Enterprise의 Windows Sandbox | 선택 사항(권장) |

> **Python 3가 없을 때**: PowerShell 내장 축약 규칙(핵심 위험 패턴만)으로 검사하며, 리포트에 `검사 엔진: fallback`으로 표시됩니다. 전체 규칙(`runner_guard.py`)을 쓰려면 Python 3를 설치하세요.

---

## 🚀 빠른 시작

```powershell
# 0) 받기
git clone https://github.com/lasesed-hub/ps-agent-runner.git
cd ps-agent-runner

# 1) 기본 동작: DRY-RUN (검증 리포트만 출력, 아무것도 실행하지 않음)
pwsh ./ps_agent_runner.ps1 examples/jobs.sample.json

# 2) VM / Windows Sandbox 안이라면: 실제 실행 (격리 환경 자동 감지)
pwsh ./ps_agent_runner.ps1 examples/jobs.sample.json -AcceptRisk

# 3) 전용 폴더/일회용 PC에서 직접 확인한 경우: -Isolated 를 붙여 실행
pwsh ./ps_agent_runner.ps1 examples/jobs.sample.json -AcceptRisk -Isolated
```

> Windows PowerShell 5.1만 있다면 `pwsh` 대신 `powershell`을 쓰세요:
> `powershell -NoProfile -ExecutionPolicy Bypass -File .\ps_agent_runner.ps1 examples\jobs.sample.json`

### 3줄 요약

1. **아무것도 안 붙이면 DRY-RUN** — 계획과 차단/경고 목록만 보여 줍니다.
2. **`-AcceptRisk`** — 실제 실행 스위치. VM/Sandbox가 아니면 **`-Isolated`로 격리 환경임을 직접 확인**해야 합니다.
3. **차단된 항목이 1개라도 있으면 `-AcceptRisk`여도 실행하지 않습니다(종료 코드 2).** 작업 파일에서 해당 명령을 고치거나 빼세요.

---

## 🛡️ 안전 설계 — 3겹 가드레일

### 1겹 · 기본값 DRY-RUN
`-AcceptRisk`를 주지 않으면 명령은 **한 줄도 실행되지 않습니다.** 대신 다음을 출력합니다.

- 작업 목록(exec 명령 미리보기 / clone 저장소·폴더·depth)
- **차단(BLOCK)** 항목과 이유, **경고(WARN)** 항목
- 사용한 검사 엔진(`python-guard` 또는 `fallback`), 작업 폴더

### 2겹 · 위험 명령 자동 차단 (항상)
`runner_guard.py`가 모든 exec 명령을 검사합니다(Python이 없으면 내장 축약 규칙). 차단 규칙에 걸리면 **`-AcceptRisk`와 무관하게 실행을 거부**합니다. 검사 전에 명령을 정규화합니다: NFKC(전각 문자 → 반각), 소문자화, PowerShell 백틱(`` ` ``) 제거(`i`e`x` → `iex`), 연속 공백 축소.

차단 규칙(일부):

| 규칙 ID | 막는 것 | 예시 |
|---|---|---|
| `disk-format` | 디스크/볼륨 포맷, 파티션 초기화 | `Format-Volume`, `format c:`, `diskpart`, `mkfs.ext4` |
| `block-device-write` | 블록 장치 직접 쓰기 | `dd if=… of=/dev/sda` |
| `recursive-delete-dangerous-target` | 시스템 루트·드라이브·홈·시스템 폴더·상위 폴더·와일드카드 재귀 삭제 | `rm -rf /`, `rm -rf ~`, `Remove-Item -Recurse -Force C:\`, `rd /s /q C:\`, `rm -rf *` |
| `registry-tamper` | 레지스트리 삭제/추가/정책 변조 | `reg delete`, `reg add …\Run`, `Set-ItemProperty HKLM:` |
| `defender-firewall-tamper` | 백신·방화벽·보안 서비스 무력화 | `Set-MpPreference -DisableRealtimeMonitoring`, `netsh advfirewall set … off` |
| `invoke-expression` | 문자열을 코드로 실행 | `iex`, `Invoke-Expression` |
| `remote-pipe-to-shell` | 원격 내용을 셸로 바로 파이프 실행 | `irm … \| iex`, `curl … \| bash`, `bash <(curl …)`, `DownloadString(` |
| `encoded-or-hidden-exec` | 인코딩/난독화 명령, 파일리스 실행 | `powershell -EncodedCommand`, `FromBase64String`, `certutil -urlcache` |
| `credential-access` | SSH 키·브라우저 비밀번호·자격 증명 저장소 | `id_rsa`, `Login Data`, `cmdkey /list`, `reg save HKLM\SAM` |
| `persistence` | 자동 실행·서비스·예약 작업·셸 프로필 | `schtasks /create`, `Register-ScheduledTask`, `crontab`, `>> ~/.bashrc` |
| `system-power-or-account` | 종료·재부팅·부팅 설정·계정/권한 변경 | `shutdown`, `Restart-Computer`, `bcdedit`, `net user … /add`, `vssadmin delete` |
| `acl-or-ownership-destruction` | 권한·소유자 일괄 변경 | `chmod -R 777 /`, `takeown /r`, `icacls … /grant Everyone` |
| `fork-bomb`, `raw-output-wipe` | 포크 폭탄, 디스크/파일 덮어쓰기 | `:(){ :\|:& };:`, `cipher /w`, `shred` |

경고(WARN) 규칙(실행은 가능, 리포트에 표시): `ExecutionPolicy Bypass`, 네트워크 다운로드(`curl`/`wget`/`iwr`), 패키지 설치(`npm install`, `pip install`, …), 관리자 권한(`sudo`, `RunAs`), 강제 푸시(`git push --force`), 일반 재귀 삭제(`rm -r ./dist`), URL 안의 자격 증명.

### 3겹 · 격리 환경 확인 (`-AcceptRisk` 전용)
`-AcceptRisk`를 줘도, 아래 중 하나가 확인되지 않으면 **실행을 거부(종료 코드 4)** 합니다.

- **Windows Sandbox** 자동 감지 (`WDAGUtilityAccount` 계정)
- **VM** 자동 감지 (Windows: `Win32_ComputerSystem` 제조사/모델에 Virtual/VMware/VirtualBox/QEMU/Hyper-V/KVM/Xen 등 · Linux: `systemd-detect-virt`)
- 환경 변수 `PS_AGENT_RUNNER_ISOLATED=1`
- **`-Isolated` 스위치** — "이건 VM, Windows Sandbox, 전용 폴더 또는 일회용 PC다"라고 직접 확인하는 옵션

> ⚠️ **이 확인은 격리를 "강제"하지 않습니다.** `Test-IsolatedEnvironment`·`-Isolated`·작업 폴더 경로 검증·명령 블록리스트는 모두 **프로그램 레벨의 사전 검사**이며, 실행되는 프로그램의 실제 파일 시스템 접근 권한을 OS(커널·컨테이너·VM) 수준에서 제한하지 못합니다. **회사 PC·운영 환경 보호 수단으로 신뢰하지 마세요.** 실제 격리는 별도 **VM / Windows Sandbox / 컨테이너**가 필수입니다.

> 💡 **전용 폴더에서 쓰는 법**: 빈 폴더 하나(예: `C:\sandbox\run`)를 만들고, 그 안에서만 `-AcceptRisk -Isolated`로 실행하세요. 작업 파일의 모든 `cwd`/`dest`는 작업 폴더 밖으로 나갈 수 없도록 검증됩니다. 단, 전용 폴더는 파일 정리를 위한 것이지 권한 격리가 아니므로, 실제 격리가 필요하면 VM / Windows Sandbox / 컨테이너 안에서 실행하세요.

---

## 📄 사용법 1 — 작업 파일 `jobs.json`

```json
{
  "version": 1,
  "defaults": {
    "shell": "auto",
    "timeoutSec": 120,
    "continueOnError": false,
    "depth": 1,
    "dest": "repos"
  },
  "workingDir": ".",
  "jobs": [
    {
      "name": "샘플 저장소 고속 클론",
      "type": "clone",
      "repos": [
        "https://github.com/octocat/Hello-World.git"
      ],
      "depth": 1,
      "dest": "repos"
    },
    {
      "name": "클론 결과 확인",
      "type": "exec",
      "shell": "auto",
      "cwd": ".",
      "timeoutSec": 60,
      "continueOnError": true,
      "command": "git -C repos/Hello-World log --oneline -1"
    }
  ]
}
```

### 필드 설명

| 필드 | 위치 | 설명 |
|---|---|---|
| `version` | 최상위 | `1` (필수값은 아니고 기본 1, 다른 값은 차단) |
| `workingDir` | 최상위 | 작업 폴더 기준 상대 경로(기본 `.`). 모든 `cwd`·`dest`는 이 폴더 안이어야 함 |
| `defaults.shell` | 최상위 | `auto`(기본, 러너를 돌리는 PowerShell 그 자체) · `pwsh` · `powershell` · `bash` · `sh` · `python3` · `python` |
| `defaults.timeoutSec` | 최상위 | exec 타임아웃(초), 1~86400, 기본 600 |
| `defaults.continueOnError` | 최상위 | 실패해도 다음 작업 계속할지(기본 false) |
| `defaults.depth` / `defaults.dest` | 최상위 | clone 기본 depth(1~50, 기본 1)와 저장 위치(기본 `repos`) |
| `jobs[].name` | 작업 | 리포트에 표시되는 이름 |
| `jobs[].type` | 작업 | `exec` 또는 `clone` |
| `jobs[].command` | exec | 실행할 명령 문자열(셸별 임시 스크립트 파일로 저장 후 실행) |
| `jobs[].cwd` | exec | 작업 폴더 기준 상대 경로(기본 `.`, 절대 경로·`..` 탈출 불가) |
| `jobs[].shell` | exec | 작업별 셸 덮어쓰기 |
| `jobs[].timeoutSec` | exec | 작업별 타임아웃(초) |
| `jobs[].repos[]` | clone | 저장소 URL 배열. `https://host/owner/repo(.git)` 또는 `git@host:owner/repo(.git)`만 허용 |
| `jobs[].dest` | clone | 클론 대상 폴더(작업 폴더 기준 상대 경로). 저장소마다 `dest/<저장소이름>`으로 클론 |
| `jobs[].depth` | clone | `git clone --depth` 값(기본 1) |

### URL 검증 규칙
- `https://` 와 `git@host:owner/repo` (scp 형식), `ssh://git@host/...` 만 허용 (평문 `http://`, `git://`, `file://` 차단)
- 로컬 경로(`/path`, `./x`, `C:\x`, `~/x`) 차단, `ext::` / `fd::` 트랜스포트(git가 로컬 명령을 실행할 수 있음) 차단
- URL 안 자격 증명(`user:pass@`, `token@`) 차단, `localhost`·사설/루프백 IP·`.local`/`.internal` 호스트 차단
- 공백·셸 메타문자·따옴표·제어문자 포함 차단, `-`로 시작하는 옵션 주입 형태 차단
- 같은 폴더 이름을 쓰는 저장소가 두 개 이상이면 경고 후 뒤의 것은 건너뜀

### 실행 결과
- 각 작업의 출력은 콘솔에 들여쓰기로 표시되고, 전체 로그가 `작업폴더/.runner-logs/run-YYYYMMDD-HHmmss/run.log`에 저장됩니다.
- 실행한 명령 원문은 같은 폴더의 `job-01-<이름>.ps1`(또는 `.sh`/`.py`) 파일로도 남습니다.
- 이미 존재하는 폴더는 다시 클론하지 않고 **건너뜁니다**(덮어쓰기·pull 없음).

---

## 📦 사용법 2 — Git 일괄 클론 (`-CloneList`)

```powershell
# repos.txt: 한 줄에 URL 하나 (# 주석 가능)
pwsh ./ps_agent_runner.ps1 -CloneList examples/repos.sample.txt -Destination ./repos -AcceptRisk -Isolated
```

- `-Destination` 기본값: `./runner-work`. 절대 경로를 주면 그 폴더 자체를 대상으로 삼습니다.
- `-Depth` 기본값 1 (`git clone --depth 1 --no-tags -- <url> <dest>/<repo이름>`).
- URL 형식이 하나라도 틀리면 **아무것도 클론하지 않고** 차단 목록을 출력합니다.

## ⌨️ 사용법 3 — 한 줄 실행 (`-Exec`)

```powershell
pwsh ./ps_agent_runner.ps1 -Exec "python3 -m unittest discover -s tests" -Shell python3 -TimeoutSec 300
# DRY-RUN → 검증 통과. 실제 실행:
pwsh ./ps_agent_runner.ps1 -Exec "python3 -m unittest discover -s tests" -Shell python3 -TimeoutSec 300 -AcceptRisk -Isolated
```

---

## 📦 Windows Sandbox 템플릿 (`sandbox/ai-runner.wsb`)

1. 이 저장소를 `C:\ai-runner-share` 폴더에 복사합니다(러너 파일만 들어 있는 전용 폴더여야 함).
2. `sandbox/ai-runner.wsb`를 더블클릭합니다.
3. Sandbox(일회용 격리 VM)가 열리고 로그온 시 자동으로:
   `powershell.exe -File …\ps_agent_runner.ps1 -JobFile …\examples\jobs.sample.json -AcceptRisk` 가 실행됩니다.
   Sandbox 안에서는 사용자명이 `WDAGUtilityAccount`라 **자동으로 격리 환경이 확인**됩니다.

- 템플릿 설정: `VGpu Disable`, `ClipboardRedirection Disable`, `MemoryInMB 4096`, `Networking Enable`(git clone용 — 오프라인 작업이면 `Disable`로 바꿔도 됩니다), 호스트 폴더 `C:\ai-runner-share` → 데스크톱 `share` 매핑.
- 다른 작업 파일을 쓰려면 `.wsb`의 `LogonCommand`에서 `-JobFile` 경로만 바꾸면 됩니다.
- ⚠️ 매핑 폴더(`C:\ai-runner-share`)에 쓰는 파일(클론 폴더, `.runner-logs`)은 호스트에 남습니다. **드라이브 루트나 문서/사진 폴더를 공유하지 마세요.**
- ⚠️ Sandbox는 닫으면 내부 변경(설치한 패키지 등)이 모두 사라집니다. `sandbox/` 폴더 자체를 HostFolder로 지정하면 `.wsb`가 자기 자신을 매핑하지 않도록 폴더를 따로 복사하는 편을 권장합니다.

---

## 🧰 `runner_guard.py` 단독 사용 (CLI)

Python 3.8+ 표준 라이브러리만으로 동작하는 크로스 플랫폼 검증기입니다. PowerShell 없이도 명령·URL·작업 파일을 미리 검사할 수 있습니다.

```bash
python3 runner_guard.py check "rm -rf /"                     # [BLOCK] … (종료 코드 2)
python3 runner_guard.py check "python3 -m unittest"          # [ALLOW] (종료 코드 0)
python3 runner_guard.py check --json "iex (irm https://x)"   # JSON 결과
python3 runner_guard.py check-file commands.txt              # 한 줄에 명령 하나씩 (# 주석)
python3 runner_guard.py check-batch commands.json --json     # 명령 문자열 JSON 배열
python3 runner_guard.py check-url https://github.com/o/r.git
python3 runner_guard.py validate-clone-list repos.txt --json
python3 runner_guard.py validate examples/jobs.sample.json   # 사람이 읽는 계획 + 검증 리포트
python3 runner_guard.py validate examples/jobs.sample.json --json
python3 runner_guard.py version
```

- 종료 코드: **0 = 통과/허용**, **2 = 차단되거나 사용법 오류**.
- PowerShell 러너는 이 스크립트를 `check-batch --json`과 `validate-clone-list --json`으로 호출해 전체 규칙을 적용합니다.

---

## 🚦 종료 코드 (`ps_agent_runner.ps1`)

| 코드 | 의미 |
|---|---|
| `0` | DRY-RUN 검증 통과, 또는 모든 작업 성공 |
| `1` | 실행 중 일부 작업 실패(로그 확인) |
| `2` | 검증 차단(위험 명령·잘못된 URL·잘못된 작업 파일) — 아무것도 실행하지 않음 |
| `3` | 사용법/설정 오류(인자 없음, 파일 없음, 소스 여러 개 등) |
| `4` | `-AcceptRisk` 실행 거부 — 격리 환경이 확인되지 않음 |

---

## ⚠️ 한계와 책임 (정직한 안내)

- **OS 수준의 파일 접근 권한 격리는 없습니다.** 이 도구는 실행되는 프로그램의 실제 파일 시스템 접근 권한을 커널·컨테이너·VM 수준에서 강제로 제한하지 못합니다. 격리 환경 확인(`Test-IsolatedEnvironment`·`-Isolated`)과 작업 폴더 경로 검증(`cwd`/`dest`)·명령 블록리스트는 모두 **프로그램 레벨의 사전 검사**일 뿐 OS 권한 격리가 아닙니다. **회사 PC·운영 환경 보호 수단으로 신뢰하지 마세요.** 실제 격리는 별도 **VM / Windows Sandbox / 컨테이너**가 필수입니다.
- **정규식 기반 차단은 완벽하지 않습니다.** 난독화(문자열 조합, 변수에 담아 실행, 다른 스크립트/저장소 안 코드)로 우회하거나, 목록에 없는 위험 명령은 통과할 수 있습니다. 반대로 지나치게 보수적으로 정상 명령(예: `C:\Users\...\Temp` 아래 재귀 삭제)을 막을 수도 있습니다 — 그런 경우 작업 파일에서 명령을 직접 수정하세요.
- **Python 3가 없는 환경에서는 축약 규칙(fallback)으로만 검사합니다.** 핵심 위험 패턴(포맷, 시스템 루트 재귀 삭제, 레지스트리/백신 변조, `iex`, 원격 파이프, 인코딩 명령, 자격 증명, 지속성, 시스템 제어 등)만 막고, `runner_guard.py`의 전체 규칙은 적용되지 않습니다.
- **클론한 저장소 안의 코드는 검사하지 않습니다.** `clone` 작업은 다운로드만 하지만, 바로 뒤의 `exec` 작업이 그 저장소의 설치·빌드 스크립트를 실행하면 그 코드는 당신 권한으로 돌아갑니다. 신뢰하는 저장소만 클론하고, 격리 환경에서 실행하세요.
- **`-Isolated`는 "내가 확인했다"는 자기 선언입니다.** 실제 격리가 아니면 아무 의미가 없습니다. 메인 PC에서 `-Isolated`를 붙이지 마세요.
- **타임아웃은 exec 작업에만 적용됩니다.** git clone에는 타임아웃이 없습니다.
- **무보증(AS IS)**: 이 소프트웨어 사용으로 발생하는 모든 손실·손해의 책임은 사용자에게 있습니다. 라이선스는 MIT입니다.

---

## 🧪 테스트

```bash
python3 -m unittest discover -s tests -v
```

- `tests/test_guard.py`는 `runner_guard.py`(명령 규칙 · 난독화 · URL 검증 · 작업 파일 검증 · CLI 종료 코드)와
  `ps_agent_runner.ps1` 정적 검사(필수 플래그·가드 호출·DRY-RUN 기본값·격리 확인·구분자 균형),
  `sandbox/ai-runner.wsb`(XML 유효성·매핑 폴더·LogonCommand), 저장소 산출물(README 상단 경고문·MIT 라이선스·샘플 파일)을 확인합니다.
- 의존성 없음: Python 3.8+ 표준 라이브러리만 사용합니다.

---

## English

**ps-agent-runner** is a zero-dependency **guarded batch runner** for isolated environments.

- **`ps_agent_runner.ps1`** (PowerShell 5.1+ / 7+, Windows/macOS/Linux):
  - Runs a JSON job list (`jobs.json`) of `clone` steps (`git clone --depth N --no-tags`, default depth 1) and `exec` steps (shell, timeout, working dir, continue-on-error).
  - **Dry-run by default**: with no flags it prints a validated plan and executes nothing.
  - **`-AcceptRisk`** actually executes. It is refused (exit code 4) unless an isolated environment is confirmed: an auto-detected VM / Windows Sandbox (`WDAGUtilityAccount`), `PS_AGENT_RUNNER_ISOLATED=1`, or the explicit `-Isolated` switch.
  - **Dangerous commands are always blocked** (exit code 2) regardless of `-AcceptRisk`: disk format, recursive delete of system roots/drives/home/wildcards, registry tampering, AV/firewall disabling, `iex`/`Invoke-Expression`, remote pipe-to-shell (`irm … | iex`, `curl … | bash`), encoded commands, credential access, persistence, system power/account changes, ACL destruction, fork bombs, disk wipes.
  - Also: `-CloneList repos.txt -Destination <dir> [-Depth 1]` for fast bulk cloning, `-Exec "<command>" [-Shell …] [-TimeoutSec N]` for one-offs, `-Json` for machine-readable plans, per-job logs under `.runner-logs/`.
  - Working directories (`cwd`, `dest`) are validated to stay inside the job's workspace; repository URLs must be `https://` or `git@host:owner/repo` (no local paths, no `file://`, no `ext::`/`fd::`, no embedded credentials, no localhost/private IPs).

- **`runner_guard.py`** (Python 3.8+, stdlib only): cross-platform command/URL/job validator and CLI (`check`, `check-file`, `check-batch`, `check-url`, `validate-clone-list`, `validate`, `version`). The PowerShell runner calls it (`check-batch`, `validate-clone-list`) for the full rule set, and falls back to a smaller built-in rule set when Python 3 is not installed.

- **`sandbox/ai-runner.wsb`**: Windows Sandbox template. Copy the repository to `C:\ai-runner-share`, double-click the `.wsb`, and the sample job is validated and executed inside a disposable VM.

- **Exit codes**: 0 OK · 1 a job failed · 2 validation blocked / bad usage · 3 usage/config error · 4 not confirmed as an isolated environment.

- **Limitations**: the regex blocklist is a safety net, not a sandbox. Obfuscated or unlisted commands can pass; code inside cloned repositories is not inspected; `-Isolated` is a self-declaration; git clones have no timeout. **This tool does not enforce OS-level file system access permission restrictions on the programs it runs** — the isolation check and workspace/command checks are program-level pre-checks only, not kernel/container/VM isolation. Do not rely on it to protect a work PC or production environment; real isolation requires a separate VM / Windows Sandbox / container. Use it only inside a VM / Windows Sandbox / disposable folder. **Provided "AS IS" without warranty; you are responsible for what you run.**

---

## 📜 License

[MIT](LICENSE) © 2026 ps-agent-runner contributors


---

## 🧰 More tools from @lasesed-hub

무의존성(MIT) AI 생산성 툴 시리즈입니다. 하나가 도움이 됐다면 다른 툴도 둘러보고 ⭐를 눌러 주세요 — 해외 사용자를 위해 모든 README는 영문 + 한국어입니다.

| Repo | What it does |
|---|---|
| [benefit-radar-kr](https://github.com/lasesed-hub/benefit-radar-kr) | Korean birthday perks, welfare programs & free contest deadlines in one PWA — [live demo](https://lasesed-hub.github.io/benefit-radar-kr/) |
| [multi-ai-hub](https://github.com/lasesed-hub/multi-ai-hub) | Quota, task log & prompt handoff hub for ChatGPT / Claude / Gemini / Ollama (CLI + local dashboard) |
| [handoff-at-14](https://github.com/lasesed-hub/handoff-at-14) | Writes a ready-to-paste `HANDOFF.md` when your AI budget hits 14% (Claude Code skill + CLI) |
| [ai-quota-queue](https://github.com/lasesed-hub/ai-quota-queue) | Auto-pause → sequential queue scheduler that stops parallel AI calls from burning quota |
| [thermal-governor-ai](https://github.com/lasesed-hub/thermal-governor-ai) | CPU/GPU thermal guardian: warn → throttle → pause → auto-resume (dry-run by default) |
| [ps-agent-runner](https://github.com/lasesed-hub/ps-agent-runner) **(this repo)** | Guarded PowerShell batch runner for isolated environments (dry-run by default) |
| [human-ai-desk](https://github.com/lasesed-hub/human-ai-desk) | Emergency input-lock killswitch + human desk ↔ AI workspace separation launcher & HUD |
| [hallu-guard-testbed](https://github.com/lasesed-hub/hallu-guard-testbed) | Hallucination taxonomy, zero-trust claim verifier, replay detection, rollback & freeze |
| [path-anchor-a](https://github.com/lasesed-hub/path-anchor-a) | Freezes project paths into `WORKSPACE_MAP.md` once so AI sessions stop hunting folders |

If one of these saves you time, a ⭐ on the repo helps others find it.
