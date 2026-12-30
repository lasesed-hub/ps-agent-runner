#Requires -Version 5.1
<#
.SYNOPSIS
  ps-agent-runner — fast, guarded batch runner for isolated environments.

.DESCRIPTION
  Zero-dependency batch runner for PowerShell 5.1+ / 7+ (works on Windows,
  macOS and Linux with pwsh). It runs a JSON job list of shell commands and
  fast git clones (--depth 1), but is SAFE BY DEFAULT:

    * Without -AcceptRisk nothing is executed — a plan is printed (DRY-RUN).
    * Every command is checked by runner_guard.py (when Python 3 is installed)
      or by a built-in fallback rule set. Dangerous commands are ALWAYS
      blocked, even with -AcceptRisk.
    * -AcceptRisk additionally requires confirmation that you are inside an
      isolated environment (VM / Windows Sandbox auto-detected, or -Isolated
      to confirm a dedicated folder/throwaway machine).

  Run it inside a VM, Windows Sandbox (see sandbox/ai-runner.wsb) or a
  disposable folder. The guard is a safety net, NOT a sandbox.

  IMPORTANT: This tool does NOT enforce OS-level file system access permissions
  on the programs it runs. The isolation check and workspace/command blocklist
  checks are program-level pre-checks only, not kernel/container/VM isolation.
  Do not rely on it to protect a work PC or a production environment. Real
  isolation requires a separate VM / Windows Sandbox / container.

.PARAMETER JobFile
  Path to a jobs JSON file (see examples/jobs.sample.json).

.PARAMETER CloneList
  Text file with one git repository URL per line. Repos are cloned with
  --depth N into -Destination.

.PARAMETER Exec
  A single command string to run as a one-off exec job.

.PARAMETER Shell
  Shell for -Exec: auto (same PowerShell host), pwsh, powershell, bash, sh,
  python3, python. Default: auto.

.PARAMETER TimeoutSec
  Timeout for -Exec in seconds. Default: 600.

.PARAMETER Depth
  git clone --depth value. Default: 1.

.PARAMETER Destination
  Destination folder for -CloneList. Default: .\runner-work

.PARAMETER AcceptRisk
  Actually execute the plan. Requires an isolated environment (auto-detected
  VM / Windows Sandbox) or the -Isolated switch.

.PARAMETER Isolated
  Explicit confirmation that this is a VM, Windows Sandbox or a dedicated
  throwaway folder/machine.

.PARAMETER DryRun
  Force dry-run (wins over -AcceptRisk).

.PARAMETER Json
  Print the plan/report as JSON.

.EXAMPLE
  pwsh ./ps_agent_runner.ps1 examples/jobs.sample.json
  (dry-run: prints the validated plan, executes nothing)

.EXAMPLE
  pwsh ./ps_agent_runner.ps1 examples/jobs.sample.json -AcceptRisk
  (runs only inside a detected VM/Windows Sandbox, or add -Isolated)

.EXAMPLE
  pwsh ./ps_agent_runner.ps1 -CloneList examples/repos.sample.txt -Destination ./repos -AcceptRisk -Isolated

.NOTES
  Exit codes: 0 OK · 1 a job failed · 2 validation blocked · 3 usage/config
  error · 4 not confirmed as isolated environment.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$JobFile,

    [string]$CloneList,

    [string]$Exec,

    [string]$Shell = "auto",

    [int]$TimeoutSec = 0,

    [int]$Depth = 1,

    [string]$Destination = "",

    [switch]$AcceptRisk,

    [switch]$Isolated,

    [switch]$DryRun,

    [switch]$Json,

    [switch]$Help
)

$ErrorActionPreference = 'Stop'

$script:Version = '1.0.1'
$script:IsolationNotice = "⚠️ 이 도구는 실행 파일의 실제 파일 시스템 접근 권한을 OS 수준에서 강제로 제한하지 못합니다. 격리 확인·경로/명령 검사는 프로그램 레벨 사전 검사일 뿐이며, 회사 PC·운영 환경 보호 수단으로 신뢰하지 마세요. 실제 격리는 별도 VM / Windows Sandbox / 컨테이너가 필수입니다."
$script:ExitOk = 0
$script:ExitJobFailed = 1
$script:ExitBlocked = 2
$script:ExitUsage = 3
$script:ExitNotIsolated = 4

$script:IsWin = $true
try {
    if ($PSVersionTable.PSEdition -eq 'Core') { $script:IsWin = [bool]$IsWindows }
} catch { $script:IsWin = $true }

$script:GuardPath = Join-Path -Path $PSScriptRoot -ChildPath 'runner_guard.py'
$script:PythonInfo = $null
$script:GuardMode = 'fallback'
$script:WorkspaceRoot = (Get-Location).Path
$script:Jobs = New-Object System.Collections.ArrayList
$script:Blocked = New-Object System.Collections.ArrayList
$script:Warnings = New-Object System.Collections.ArrayList
$script:AllowedShells = @('auto', 'pwsh', 'powershell', 'bash', 'sh', 'python3', 'python')

# --------------------------------------------------------------------------- #
# Output helpers
# --------------------------------------------------------------------------- #
function Write-Info {
    param([string]$Text)
    Write-Host $Text
}
function Write-Good {
    param([string]$Text)
    Write-Host $Text -ForegroundColor Green
}
function Write-WarnMsg {
    param([string]$Text)
    Write-Host $Text -ForegroundColor Yellow
}
function Write-ErrMsg {
    param([string]$Text)
    Write-Host $Text -ForegroundColor Red
}

function Show-Usage {
    $text = @"
ps-agent-runner v$($script:Version) — guarded batch runner (default: DRY-RUN)

USAGE
  pwsh ./ps_agent_runner.ps1 <jobs.json> [-AcceptRisk [-Isolated]] [-DryRun] [-Json]
  pwsh ./ps_agent_runner.ps1 -CloneList <repos.txt> [-Destination <dir>] [-Depth 1] [-AcceptRisk [-Isolated]]
  pwsh ./ps_agent_runner.ps1 -Exec "<command>" [-Shell auto|pwsh|powershell|bash|sh|python3|python] [-TimeoutSec 600]

SAFETY
  * 기본 동작은 DRY-RUN 입니다. 실제 실행은 -AcceptRisk 로만 켜집니다.
  * -AcceptRisk 는 격리 환경(VM / Windows Sandbox 자동 감지) 또는 -Isolated
    (전용 폴더·일회용 PC 확인) 가 있어야 동작합니다.
  * 위험 명령(포맷, 시스템 루트 재귀 삭제, 레지스트리/백신 변조, iex, 원격
    파이프 실행, 인코딩 명령 등)은 -AcceptRisk 여부와 무관하게 항상 차단됩니다.
  * 이 도구는 실행 파일의 실제 파일 시스템 접근 권한을 OS 수준에서 강제로 제한하지
    못합니다. 프로그램 레벨 경로/블록리스트 검사일 뿐 OS 권한 격리가 아니므로 회사 PC·
    운영 환경 보호 수단으로 신뢰하지 마세요. 실제 격리는 별도 VM / Windows Sandbox /
    컨테이너가 필수입니다.

EXIT CODES
  0 OK · 1 작업 실패 · 2 검증 차단 · 3 사용법/설정 오류 · 4 격리 환경 미확인
"@
    Write-Host $text
}

function Write-LogLine {
    param([string]$LogFile, [string]$Text)
    if (-not $LogFile) { return }
    try {
        [System.IO.File]::AppendAllText($LogFile, $Text + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

# --------------------------------------------------------------------------- #
# Environment / guard helpers
# --------------------------------------------------------------------------- #
function Resolve-PythonInfo {
    if ($null -ne $script:PythonInfo) { return $script:PythonInfo }
    $cands = New-Object System.Collections.ArrayList
    if ($env:PS_AGENT_RUNNER_PYTHON) { [void]$cands.Add(@{ Exe = $env:PS_AGENT_RUNNER_PYTHON; Prefix = @() }) }
    [void]$cands.Add(@{ Exe = 'python3'; Prefix = @() })
    [void]$cands.Add(@{ Exe = 'python'; Prefix = @() })
    if ($script:IsWin) { [void]$cands.Add(@{ Exe = 'py'; Prefix = @('-3') }) }
    foreach ($c in $cands) {
        $cmd = Get-Command -Name $c.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            $prefix = @($c.Prefix)
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                $verOut = & $c.Exe @prefix --version 2>&1 | Out-String
                $verCode = $LASTEXITCODE
            } finally {
                $ErrorActionPreference = $prevEap
            }
            if ($verCode -eq 0 -and $verOut -match 'Python 3\.') {
                $script:PythonInfo = $c
                return $c
            }
        } catch { }
    }
    $script:PythonInfo = $false
    return $false
}

function Invoke-GuardCli {
    param([string[]]$GuardArgs)
    $py = Resolve-PythonInfo
    if (-not $py) { return $null }
    if (-not (Test-Path -LiteralPath $script:GuardPath -PathType Leaf)) { return $null }
    $all = @()
    $all += @($py.Prefix)
    $all += @($script:GuardPath)
    $all += @($GuardArgs)
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $outText = & $py.Exe @all 2>$null | Out-String
        $code = $LASTEXITCODE
    } catch {
        return $null
    } finally {
        $ErrorActionPreference = $prevEap
    }
    return @{ ExitCode = $code; Text = $outText }
}

function Test-IsolatedEnvironment {
    # 참고: 이 함수는 "격리 환경으로 보이는가"를 감지만 할 뿐, 실행되는 프로그램의
    # 파일 시스템 접근 권한을 OS 수준에서 강제로 제한하지 못한다(프로그램 레벨 사전 검사).
    $reasons = New-Object System.Collections.ArrayList
    if ($env:USERNAME -eq 'WDAGUtilityAccount' -or $env:USER -eq 'WDAGUtilityAccount') {
        [void]$reasons.Add('Windows Sandbox (WDAGUtilityAccount)')
    }
    if ($env:PS_AGENT_RUNNER_ISOLATED -eq '1') {
        [void]$reasons.Add('PS_AGENT_RUNNER_ISOLATED=1')
    }
    if ($script:IsWin) {
        try {
            $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
            $sig = ("$($cs.Manufacturer) $($cs.Model)").ToLowerInvariant()
            if ($sig -match 'virtual|vmware|virtualbox|qemu|hyper-v|kvm|xen|parallels|bochs') {
                [void]$reasons.Add("VM 감지: $($cs.Manufacturer) $($cs.Model)".Trim())
            }
        } catch { }
    } else {
        try {
            $detect = Get-Command -Name 'systemd-detect-virt' -ErrorAction SilentlyContinue
            if ($detect) {
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = 'Continue'
                try {
                    $v = & $detect.Source 2>$null
                    $detectCode = $LASTEXITCODE
                } finally {
                    $ErrorActionPreference = $prevEap
                }
                if ($detectCode -eq 0 -and $v -and ($v -ne 'none')) {
                    [void]$reasons.Add("VM/컨테이너 감지: $v")
                }
            }
        } catch { }
    }
    return $reasons
}

# --------------------------------------------------------------------------- #
# Path / URL helpers (PowerShell-side fallback validation)
# --------------------------------------------------------------------------- #
function Test-PathInside {
    param([string]$Child, [string]$Parent)
    $seps = [char[]]@([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
    $p = [System.IO.Path]::GetFullPath($Parent).TrimEnd($seps)
    $c = [System.IO.Path]::GetFullPath($Child).TrimEnd($seps)
    if ($script:IsWin) { $cmp = [System.StringComparison]::OrdinalIgnoreCase } else { $cmp = [System.StringComparison]::Ordinal }
    if ($c.Equals($p, $cmp)) { return $true }
    $prefix = $p + [System.IO.Path]::DirectorySeparatorChar
    return $c.StartsWith($prefix, $cmp)
}

function Resolve-RelPath {
    param([string]$Value, [string]$BaseDir, [string]$What)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        return @{ Ok = $false; Reason = "${What}: 비어 있지 않은 상대 경로가 필요합니다."; Path = $null }
    }
    if ($Value.IndexOf([char]0) -ge 0) {
        return @{ Ok = $false; Reason = "${What}: NUL 문자가 있습니다."; Path = $null }
    }
    if ($Value.StartsWith('~') -or $Value.StartsWith('/') -or $Value.StartsWith('\') -or $Value -match '^[A-Za-z]:') {
        return @{ Ok = $false; Reason = "${What}: 절대 경로·홈 경로는 허용하지 않습니다($Value)."; Path = $null }
    }
    try {
        $baseFull = [System.IO.Path]::GetFullPath($BaseDir)
        $combined = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($baseFull, $Value))
    } catch {
        return @{ Ok = $false; Reason = "${What}: 경로 형식이 올바르지 않습니다($Value)."; Path = $null }
    }
    if (-not (Test-PathInside -Child $combined -Parent $BaseDir)) {
        return @{ Ok = $false; Reason = "${What}: 작업 폴더 밖으로 벗어납니다($Value)."; Path = $null }
    }
    return @{ Ok = $true; Reason = ""; Path = $combined }
}

function Get-RepoDirName {
    param([string]$Url)
    $u = $Url.Trim().TrimEnd('/')
    $path = $u
    if ($u -match '://') {
        $uri = $null
        if ([System.Uri]::TryCreate($u, [System.UriKind]::Absolute, [ref]$uri)) { $path = $uri.AbsolutePath }
    } elseif ($u -match ':') {
        $path = $u.Substring($u.IndexOf(':') + 1)
    }
    $parts = $path.TrimEnd('/').Split('/')
    $name = $parts[$parts.Length - 1]
    if ($name.ToLowerInvariant().EndsWith('.git')) { $name = $name.Substring(0, $name.Length - 4) }
    $name = [regex]::Replace($name, '[^A-Za-z0-9._-]', '_').Trim('.')
    if ([string]::IsNullOrWhiteSpace($name) -or $name -eq '.' -or $name -eq '..') { $name = 'repo' }
    if ($name.Length -gt 80) { $name = $name.Substring(0, 80) }
    return $name
}

function Test-RepoUrlFallback {
    param([string]$Url)
    if ([string]::IsNullOrWhiteSpace($Url)) { return @{ Ok = $false; Reason = '빈 URL입니다.' } }
    $u = $Url.Trim()
    if ($u.Length -gt 512) { return @{ Ok = $false; Reason = 'URL이 너무 깁니다.' } }
    if ($u -match '[\s"''`(){}<>|;&\\]') { return @{ Ok = $false; Reason = 'URL에 공백 또는 셸 메타문자가 있습니다.' } }
    $low = $u.ToLowerInvariant()
    if ($low.StartsWith('-')) { return @{ Ok = $false; Reason = '옵션 주입 형태의 URL은 허용하지 않습니다.' } }
    if ($low -match '::' -or $low.StartsWith('ext:') -or $low.StartsWith('fd:')) { return @{ Ok = $false; Reason = 'git ext::/fd:: 트랜스포트(로컬 명령 실행)는 차단합니다.' } }
    if ($low -match '^(file:|/|\./|\.\./|~|[a-z]:[\\/])') { return @{ Ok = $false; Reason = '로컬 경로는 허용하지 않습니다(원격 URL만 가능).' } }
    if ($low -notmatch '://') {
        if ($low -match '^[a-z0-9][a-z0-9._-]*@([a-z0-9.-]+\.[a-z]{2,}):([a-z0-9._/-]+)$') {
            $h = $Matches[1]
            if ($h -eq 'localhost' -or $h -match '\.(local|internal)$') { return @{ Ok = $false; Reason = '로컬/사설 호스트는 허용하지 않습니다.' } }
            return @{ Ok = $true; Reason = '' }
        }
        return @{ Ok = $false; Reason = '허용되지 않는 형식입니다(https://... 또는 git@host:owner/repo).' }
    }
    $uri = $null
    if (-not [System.Uri]::TryCreate($u, [System.UriKind]::Absolute, [ref]$uri)) { return @{ Ok = $false; Reason = 'URL 파싱에 실패했습니다.' } }
    $scheme = $uri.Scheme.ToLowerInvariant()
    if ($scheme -eq 'http') { return @{ Ok = $false; Reason = '평문 HTTP는 허용하지 않습니다(HTTPS만 가능).' } }
    if ($scheme -ne 'https' -and $scheme -ne 'ssh') { return @{ Ok = $false; Reason = "허용되지 않는 스킴입니다: $scheme" } }
    if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
        if (-not ($scheme -eq 'ssh' -and $uri.UserInfo -eq 'git')) { return @{ Ok = $false; Reason = 'URL에 자격 증명(사용자 정보)을 넣지 마세요.' } }
    }
    $h = $uri.Host.ToLowerInvariant()
    if ($h -eq 'localhost' -or $h -match '\.(local|internal|localhost)$') { return @{ Ok = $false; Reason = '로컬/사설 호스트는 허용하지 않습니다.' } }
    if ($h -match '^\d+\.\d+\.\d+\.\d+$' -or $h.StartsWith('[')) { return @{ Ok = $false; Reason = 'IP 주소 호스트는 허용하지 않습니다(도메인 사용).' } }
    if ($uri.AbsolutePath.Trim('/') -eq '') { return @{ Ok = $false; Reason = '저장소 경로가 없습니다.' } }
    return @{ Ok = $true; Reason = '' }
}

function Test-CommandFallback {
    param([string]$Text)
    $findings = New-Object System.Collections.ArrayList
    $norm = $Text -replace '`', ''
    $norm = [regex]::Replace($norm, '\s+', ' ').Trim().ToLowerInvariant()
    $rules = @(
        @{ Id = 'disk-format'; Pattern = '\b(format-volume|clear-disk|initialize-disk|diskpart|mkfs(\.\w+)?|format(\.com)?\s+[a-z]:)'; Reason = '디스크 포맷/파티션 초기화 명령입니다.' },
        @{ Id = 'recursive-delete-dangerous-target'; Pattern = '\b(rm|remove-item|ri|rd|rmdir|del|erase)\b.*(\s-(recurse|rec|r|rf|fr|force|fo)\b|\s/(s|q)\b).*(\s(/|/\*|[a-z]:\\?|\$env:(systemroot|windir|userprofile|programfiles)|\$home|~|\*|\.\.)(\s|$|["'']|[;|&]))'; Reason = '시스템 루트·드라이브·홈·상위 폴더·와일드카드 재귀 삭제입니다.' },
        @{ Id = 'registry-tamper'; Pattern = '\breg(\.exe)?\s+(delete|add|import|restore)\b|(remove-item|remove-itemproperty|set-itemproperty|new-itemproperty|new-item)\b.*\b(hklm:|hkcu:|hkcr:|registry::|hkey_)'; Reason = '레지스트리 삭제·변조 명령입니다.' },
        @{ Id = 'defender-firewall-tamper'; Pattern = 'set-mppreference.*-disable|add-mppreference.*-exclusion|mpcmdrun.*-removedefinitions|netsh\s+advfirewall\s+set.*state\s+off|set-netfirewallprofile.*-enabled.*(false|\b0\b)'; Reason = '백신·방화벽 무력화 시도입니다.' },
        @{ Id = 'invoke-expression'; Pattern = '(^|[\s;(|&])(iex|invoke-expression)([\s;(|&]|$)'; Reason = 'Invoke-Expression(iex)는 문자열을 코드로 실행하는 통로라 차단합니다.' },
        @{ Id = 'remote-pipe-to-shell'; Pattern = '(iwr|irm|invoke-webrequest|invoke-restmethod|curl|wget).*\|\s*(sudo\s+)?(iex|invoke-expression|pwsh|powershell|bash|sh|zsh|python3?|node|cmd)'; Reason = '원격에서 받은 내용을 셸로 바로 파이프 실행합니다.' },
        @{ Id = 'encoded-or-hidden-exec'; Pattern = '(powershell|pwsh)(\.exe)?\s.*-(e|ec|enc|encodedcommand)\b|frombase64string|certutil.*-(urlcache|decode)|bitsadmin.*/transfer'; Reason = '인코딩/난독화 명령 또는 파일리스 실행 도구입니다.' },
        @{ Id = 'credential-access'; Pattern = 'id_rsa|id_ed25519|\.ssh[\\/]|login data|logins\.json|ntds\.dit|cmdkey\s+/list|vaultcmd|mimikatz|hkey_local_machine\\sam'; Reason = '자격 증명·키·비밀번호 저장소 접근입니다.' },
        @{ Id = 'persistence'; Pattern = 'schtasks.*/create|register-scheduledtask|new-service|\bsc(\.exe)?\s+create|crontab|systemctl\s+(enable|link)'; Reason = '자동 실행·서비스·예약 작업 등 지속성 등록입니다.' },
        @{ Id = 'system-power-or-account'; Pattern = '\b(shutdown|reboot|poweroff|halt)\b|stop-computer|restart-computer|bcdedit|net\s+user.*\/(add|delete)|net\s+localgroup|add-localgroupmember|new-localuser|vssadmin.*delete'; Reason = '시스템 종료·재부팅·계정/권한 변경입니다.' },
        @{ Id = 'raw-output-wipe'; Pattern = 'cipher(\.exe)?.*\/w|\bshred\b|\bsrm\b|\bdd\b.*of=/dev/'; Reason = '디스크/파일을 덮어써 지우는 명령입니다.' },
        @{ Id = 'fork-bomb'; Pattern = ':\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:'; Reason = '포크 폭탄 패턴입니다.' }
    )
    foreach ($r in $rules) {
        if ($norm -match $r.Pattern) {
            [void]$findings.Add(@{ rule = $r.Id; severity = 'block'; reason = $r.Reason })
        }
    }
    if ($norm -match '\bexecutionpolicy\s+bypass\b|\b-ep\s+bypass\b') {
        [void]$findings.Add(@{ rule = 'execution-policy-bypass'; severity = 'warn'; reason = 'ExecutionPolicy 우회 플래그가 포함되어 있습니다.' })
    }
    if ($norm -match '\b(rm|remove-item|ri|rd|rmdir|del|erase)\b.*(\s-(recurse|rec|r|rf|fr|force|fo)\b|\s/(s|q)\b)') {
        $hasBlock = $false
        foreach ($f in $findings) { if ($f.rule -eq 'recursive-delete-dangerous-target') { $hasBlock = $true } }
        if (-not $hasBlock) {
            [void]$findings.Add(@{ rule = 'recursive-delete'; severity = 'warn'; reason = '재귀 삭제 명령이 포함되어 있습니다(대상 경로를 꼭 확인하세요).' })
        }
    }
    if ($norm -match '\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b') {
        [void]$findings.Add(@{ rule = 'network-fetch'; severity = 'warn'; reason = '네트워크에서 파일을 내려받는 명령이 포함되어 있습니다.' })
    }
    return $findings
}

# --------------------------------------------------------------------------- #
# Plan building
# --------------------------------------------------------------------------- #
function Add-BlockedItem {
    param([int]$Index, [string]$Job, [string]$Rule, [string]$Reason)
    [void]$script:StructuralBlocked.Add(@{ index = $Index; job = $Job; rule = $Rule; reason = $Reason })
}

function Add-WarningItem {
    param([int]$Index, [string]$Job, [string]$Rule, [string]$Reason)
    [void]$script:StructuralWarnings.Add(@{ index = $Index; job = $Job; rule = $Rule; reason = $Reason })
}

function Sync-Findings {
    $script:Blocked = New-Object System.Collections.ArrayList
    $script:Warnings = New-Object System.Collections.ArrayList
    foreach ($b in $script:StructuralBlocked) { [void]$script:Blocked.Add($b) }
    foreach ($w in $script:StructuralWarnings) { [void]$script:Warnings.Add($w) }
    foreach ($job in $script:Jobs) {
        $label = "$($job.name) (#$(($job.index) + 1))"
        foreach ($f in @($job.findings)) {
            if ($null -eq $f) { continue }
            if ($f.severity -eq 'block') {
                [void]$script:Blocked.Add(@{ index = $job.index; job = $label; rule = $f.rule; reason = $f.reason })
            } else {
                [void]$script:Warnings.Add(@{ index = $job.index; job = $label; rule = $f.rule; reason = $f.reason })
            }
        }
    }
}

function Get-JsonProp {
    param($Obj, [string]$Name, $Default)
    if ($null -eq $Obj) { return $Default }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    if ($null -eq $prop.Value) { return $Default }
    return $prop.Value
}

function Test-IsInteger {
    param($Value)
    return ($Value -is [int]) -or ($Value -is [long]) -or ($Value -is [int16]) -or ($Value -is [byte])
}

function Add-ExecJobPlan {
    param([string]$Name, [string]$CommandText, [string]$ShellName, [int]$Timeout, [string]$CwdRaw, [string]$CwdAbs, [bool]$ContinueOnError, [int]$Index)
    $job = @{
        index           = $Index
        name            = $Name
        type            = 'exec'
        shell           = $ShellName
        command         = $CommandText
        cwd             = $CwdRaw
        cwdPath         = $CwdAbs
        timeoutSec      = $Timeout
        continueOnError = $ContinueOnError
        verdict         = 'allow'
        findings        = @()
    }
    [void]$script:Jobs.Add($job)
    return $job
}

function Add-CloneJobPlan {
    param([string]$Name, [string]$DestRaw, [string]$DestAbs, [int]$DepthValue, $Repos, [bool]$ContinueOnError, [int]$Index)
    $job = @{
        index           = $Index
        name            = $Name
        type            = 'clone'
        depth           = $DepthValue
        dest            = $DestRaw
        destPath        = $DestAbs
        repos           = [System.Collections.ArrayList]$Repos
        continueOnError = $ContinueOnError
        verdict         = 'allow'
        findings        = @()
    }
    [void]$script:Jobs.Add($job)
    return $job
}

function Apply-Findings {
    param($Job, $Findings, [string]$Label)
    $arr = @()
    foreach ($f in @($Findings)) {
        if ($null -ne $f) { $arr += $f }
    }
    $Job.findings = $arr
    $Job.verdict = 'allow'
    foreach ($f in $arr) {
        if ($f.severity -eq 'block') { $Job.verdict = 'block' }
    }
}

function Build-PlanFromJobFile {
    param([string]$Path)
    $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $Path))
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        Write-ErrMsg "작업 파일을 찾을 수 없습니다: $Path"
        return $false
    }
    $baseDir = Split-Path -Parent $full
    $script:WorkspaceRoot = $baseDir
    $raw = [System.IO.File]::ReadAllText($full, [System.Text.Encoding]::UTF8)
    $data = $null
    try {
        $data = $raw | ConvertFrom-Json
    } catch {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-json' -Reason ("JSON 파싱 실패: " + $_.Exception.Message)
        return $true
    }
    if ($data -isnot [System.Management.Automation.PSCustomObject]) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-job-file' -Reason '최상위는 JSON 객체여야 합니다.'
        return $true
    }

    $version = Get-JsonProp -Obj $data -Name 'version' -Default 1
    if (-not (Test-IsInteger $version) -or ([int]$version -ne 1)) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-version' -Reason "지원하지 않는 version 값입니다(지원: 1)."
    }

    $defaultsRaw = Get-JsonProp -Obj $data -Name 'defaults' -Default $null
    if ($null -ne $defaultsRaw -and ($defaultsRaw -isnot [System.Management.Automation.PSCustomObject])) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-defaults' -Reason 'defaults는 JSON 객체여야 합니다.'
        $defaultsRaw = $null
    }
    $defShell = Get-JsonProp -Obj $defaultsRaw -Name 'shell' -Default 'auto'
    $defTimeout = Get-JsonProp -Obj $defaultsRaw -Name 'timeoutSec' -Default 600
    $defContinue = Get-JsonProp -Obj $defaultsRaw -Name 'continueOnError' -Default $false
    $defDepth = Get-JsonProp -Obj $defaultsRaw -Name 'depth' -Default 1
    $defDest = Get-JsonProp -Obj $defaultsRaw -Name 'dest' -Default 'repos'

    if ($script:AllowedShells -notcontains [string]$defShell) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-defaults' -Reason "defaults.shell 값이 올바르지 않습니다: $defShell"
        $defShell = 'auto'
    }
    if (-not (Test-IsInteger $defTimeout) -or ([long]$defTimeout -lt 1) -or ([long]$defTimeout -gt 86400)) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-defaults' -Reason 'defaults.timeoutSec은 1~86400 정수여야 합니다.'
        $defTimeout = 600
    }
    if (-not ($defContinue -is [bool])) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-defaults' -Reason 'defaults.continueOnError는 true/false여야 합니다.'
        $defContinue = $false
    }
    if (-not (Test-IsInteger $defDepth) -or ([int]$defDepth -lt 1) -or ([int]$defDepth -gt 50)) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-defaults' -Reason 'defaults.depth는 1~50 정수여야 합니다.'
        $defDepth = 1
    }
    if (-not ($defDest -is [string]) -or [string]::IsNullOrWhiteSpace($defDest)) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-defaults' -Reason 'defaults.dest는 비어 있지 않은 상대 경로여야 합니다.'
        $defDest = 'repos'
    }

    $workingDirRaw = Get-JsonProp -Obj $data -Name 'workingDir' -Default '.'
    $wsRes = Resolve-RelPath -Value ([string]$workingDirRaw) -BaseDir $baseDir -What 'workingDir'
    if (-not $wsRes.Ok) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-working-dir' -Reason $wsRes.Reason
        $wsRoot = $baseDir
    } else {
        $wsRoot = $wsRes.Path
    }
    $script:WorkspaceRoot = $wsRoot

    $jobsRaw = Get-JsonProp -Obj $data -Name 'jobs' -Default $null
    if ($null -ne $jobsRaw -and ($jobsRaw -is [System.Management.Automation.PSCustomObject])) {
        $jobsRaw = @($jobsRaw)
    }
    if ($null -eq $jobsRaw -or ($jobsRaw -isnot [System.Array])) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-jobs' -Reason 'jobs는 1개 이상의 작업이 담긴 배열이어야 합니다.'
        return $true
    }
    if ($jobsRaw.Count -eq 0) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-jobs' -Reason 'jobs가 비어 있습니다.'
        return $true
    }
    if ($jobsRaw.Count -gt 500) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'too-many-jobs' -Reason '작업이 너무 많습니다(최대 500개).'
        return $true
    }

    for ($i = 0; $i -lt $jobsRaw.Count; $i++) {
        $rawJob = $jobsRaw[$i]
        $label = "jobs[$i]"
        if ($rawJob -isnot [System.Management.Automation.PSCustomObject]) {
            Add-BlockedItem -Index $i -Job $label -Rule 'invalid-job' -Reason '작업은 JSON 객체여야 합니다.'
            continue
        }
        $jType = [string](Get-JsonProp -Obj $rawJob -Name 'type' -Default 'exec')
        $jName = Get-JsonProp -Obj $rawJob -Name 'name' -Default ("job-" + ($i + 1))
        if (-not ($jName -is [string]) -or [string]::IsNullOrWhiteSpace($jName)) {
            Add-BlockedItem -Index $i -Job $label -Rule 'invalid-job' -Reason 'name은 비어 있지 않은 문자열이어야 합니다.'
            $jName = "job-" + ($i + 1)
        }
        $label = "$jName (#" + ($i + 1) + ")"

        if (@('exec', 'clone') -notcontains $jType) {
            Add-BlockedItem -Index $i -Job $label -Rule 'invalid-job' -Reason "알 수 없는 type 값입니다: $jType (허용: exec, clone)"
            continue
        }
        $coe = Get-JsonProp -Obj $rawJob -Name 'continueOnError' -Default $defContinue
        if (-not ($coe -is [bool])) {
            Add-BlockedItem -Index $i -Job $label -Rule 'invalid-job' -Reason 'continueOnError는 true/false여야 합니다.'
            $coe = [bool]$coe
        }

        if ($jType -eq 'exec') {
            $cmdText = Get-JsonProp -Obj $rawJob -Name 'command' -Default $null
            if (-not ($cmdText -is [string]) -or [string]::IsNullOrWhiteSpace($cmdText)) {
                Add-BlockedItem -Index $i -Job $label -Rule 'invalid-job' -Reason 'exec 작업에는 비어 있지 않은 command 문자열이 필요합니다.'
                continue
            }
            if ($cmdText.Length -gt 20000) {
                Add-BlockedItem -Index $i -Job $label -Rule 'command-too-long' -Reason 'command가 너무 깁니다(최대 20000자).'
                continue
            }
            $jShell = [string](Get-JsonProp -Obj $rawJob -Name 'shell' -Default $defShell)
            if ($script:AllowedShells -notcontains $jShell) {
                Add-BlockedItem -Index $i -Job $label -Rule 'invalid-shell' -Reason "허용되지 않는 shell 값입니다: $jShell"
                $jShell = 'auto'
            }
            $jTimeout = Get-JsonProp -Obj $rawJob -Name 'timeoutSec' -Default $defTimeout
            if (-not (Test-IsInteger $jTimeout) -or ([long]$jTimeout -lt 1) -or ([long]$jTimeout -gt 86400)) {
                Add-BlockedItem -Index $i -Job $label -Rule 'invalid-timeout' -Reason 'timeoutSec은 1~86400 정수여야 합니다.'
                $jTimeout = 600
            }
            $cwdRaw = [string](Get-JsonProp -Obj $rawJob -Name 'cwd' -Default '.')
            $cwdRes = Resolve-RelPath -Value $cwdRaw -BaseDir $wsRoot -What "$label cwd"
            if (-not $cwdRes.Ok) {
                Add-BlockedItem -Index $i -Job $label -Rule 'invalid-cwd' -Reason $cwdRes.Reason
                continue
            }
            $job = Add-ExecJobPlan -Name $jName -CommandText $cmdText -ShellName $jShell -Timeout ([int]$jTimeout) -CwdRaw $cwdRaw -CwdAbs $cwdRes.Path -ContinueOnError ([bool]$coe) -Index $i
            Apply-Findings -Job $job -Findings (Test-CommandFallback -Text $cmdText) -Label $label
        }
        else {
            $reposRaw = Get-JsonProp -Obj $rawJob -Name 'repos' -Default $null
            if ($null -eq $reposRaw -or ($reposRaw -isnot [System.Array]) -or $reposRaw.Count -eq 0) {
                Add-BlockedItem -Index $i -Job $label -Rule 'invalid-job' -Reason 'clone 작업에는 1개 이상의 repos 배열이 필요합니다.'
                continue
            }
            if ($reposRaw.Count -gt 200) {
                Add-BlockedItem -Index $i -Job $label -Rule 'too-many-repos' -Reason '저장소가 너무 많습니다(최대 200개).'
                continue
            }
            $jDepth = Get-JsonProp -Obj $rawJob -Name 'depth' -Default $defDepth
            if (-not (Test-IsInteger $jDepth) -or ([int]$jDepth -lt 1) -or ([int]$jDepth -gt 50)) {
                Add-BlockedItem -Index $i -Job $label -Rule 'invalid-depth' -Reason 'depth는 1~50 정수여야 합니다.'
                $jDepth = 1
            }
            $destRaw = [string](Get-JsonProp -Obj $rawJob -Name 'dest' -Default $defDest)
            $destRes = Resolve-RelPath -Value $destRaw -BaseDir $wsRoot -What "$label dest"
            if (-not $destRes.Ok) {
                Add-BlockedItem -Index $i -Job $label -Rule 'invalid-dest' -Reason $destRes.Reason
                continue
            }
            $repoItems = New-Object System.Collections.ArrayList
            $repoFindings = New-Object System.Collections.ArrayList
            $seenDirs = @{}
            for ($r = 0; $r -lt $reposRaw.Count; $r++) {
                $urlVal = $reposRaw[$r]
                if (-not ($urlVal -is [string])) {
                    [void]$repoFindings.Add(@{ rule = 'invalid-repo-url'; severity = 'block'; reason = "repos[$r]: 저장소 URL이 문자열이 아닙니다." })
                    continue
                }
                $urlTrim = $urlVal.Trim()
                $urlCheck = Test-RepoUrlFallback -Url $urlTrim
                if (-not $urlCheck.Ok) {
                    [void]$repoFindings.Add(@{ rule = 'invalid-repo-url'; severity = 'block'; reason = "repos[$r]: $($urlCheck.Reason) ($urlTrim)" })
                    continue
                }
                $dirName = Get-RepoDirName -Url $urlTrim
                if ($seenDirs.ContainsKey($dirName.ToLowerInvariant())) {
                    [void]$repoFindings.Add(@{ rule = 'duplicate-repo-name'; severity = 'warn'; reason = "같은 폴더 이름($dirName)을 쓰는 저장소가 둘 이상이라 뒤의 것은 건너뜁니다." })
                } else {
                    $seenDirs[$dirName.ToLowerInvariant()] = $true
                    [void]$repoItems.Add(@{ url = $urlTrim; dir = $dirName })
                }
            }
            $job = Add-CloneJobPlan -Name $jName -DestRaw $destRaw -DestAbs $destRes.Path -DepthValue ([int]$jDepth) -Repos $repoItems -ContinueOnError ([bool]$coe) -Index $i
            Apply-Findings -Job $job -Findings $repoFindings -Label $label
        }
    }
    return $true
}

function Build-PlanFromCloneList {
    param([string]$Path, [string]$DestParam, [int]$DepthValue)
    $full = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine((Get-Location).Path, $Path))
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        Write-ErrMsg "클론 목록 파일을 찾을 수 없습니다: $Path"
        return $false
    }
    $cwd = (Get-Location).Path
    $destRaw = 'runner-work'
    $wsRoot = $cwd
    if (-not [string]::IsNullOrWhiteSpace($DestParam)) {
        if ([System.IO.Path]::IsPathRooted($DestParam)) {
            $wsRoot = [System.IO.Path]::GetFullPath($DestParam)
            $destRaw = '.'
        } else {
            $destRaw = $DestParam
        }
    }
    $script:WorkspaceRoot = $wsRoot
    $destRes = Resolve-RelPath -Value $destRaw -BaseDir $wsRoot -What 'Destination'
    if (-not $destRes.Ok) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-dest' -Reason $destRes.Reason
        return $true
    }
    if ($DepthValue -lt 1 -or $DepthValue -gt 50) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-depth' -Reason 'Depth는 1~50 정수여야 합니다.'
        $DepthValue = 1
    }
    $lines = [System.IO.File]::ReadAllLines($full, [System.Text.Encoding]::UTF8)
    $repoItems = New-Object System.Collections.ArrayList
    $repoFindings = New-Object System.Collections.ArrayList
    $seenDirs = @{}
    $lineNo = 0
    foreach ($line in $lines) {
        $lineNo++
        $s = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($s) -or $s.StartsWith('#')) { continue }
        $urlCheck = Test-RepoUrlFallback -Url $s
        if (-not $urlCheck.Ok) {
            [void]$repoFindings.Add(@{ rule = 'invalid-repo-url'; severity = 'block'; reason = "line ${lineNo}: $($urlCheck.Reason) ($s)" })
            continue
        }
        $dirName = Get-RepoDirName -Url $s
        if ($seenDirs.ContainsKey($dirName.ToLowerInvariant())) {
            [void]$repoFindings.Add(@{ rule = 'duplicate-repo-name'; severity = 'warn'; reason = "line ${lineNo}: 같은 폴더 이름($dirName)이라 건너뜁니다." })
        } else {
            $seenDirs[$dirName.ToLowerInvariant()] = $true
            [void]$repoItems.Add(@{ url = $s; dir = $dirName })
        }
    }
    if ($repoItems.Count -eq 0 -and $repoFindings.Count -eq 0) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'empty-clone-list' -Reason '클론 목록에 유효한 URL이 없습니다.'
        return $true
    }
    $job = Add-CloneJobPlan -Name '저장소 일괄 클론' -DestRaw $destRaw -DestAbs $destRes.Path -DepthValue $DepthValue -Repos $repoItems -ContinueOnError $false -Index 0
    Apply-Findings -Job $job -Findings $repoFindings -Label '저장소 일괄 클론'
    return $true
}

function Build-PlanFromExec {
    param([string]$CommandText, [string]$ShellName, [int]$Timeout)
    $script:WorkspaceRoot = (Get-Location).Path
    if ($script:AllowedShells -notcontains $ShellName) {
        Add-BlockedItem -Index -1 -Job '-' -Rule 'invalid-shell' -Reason "허용되지 않는 shell 값입니다: $ShellName"
        return $true
    }
    if ($Timeout -le 0) { $Timeout = 600 }
    $job = Add-ExecJobPlan -Name 'one-off' -CommandText $CommandText -ShellName $ShellName -Timeout $Timeout -CwdRaw '.' -CwdAbs (Get-Location).Path -ContinueOnError $false -Index 0
    Apply-Findings -Job $job -Findings (Test-CommandFallback -Text $CommandText) -Label 'one-off'
    return $true
}

# --------------------------------------------------------------------------- #
# Cross-check with runner_guard.py (full rule set) when Python 3 is available
# --------------------------------------------------------------------------- #
function Update-PlanWithGuard {
    $py = Resolve-PythonInfo
    if (-not $py -or -not (Test-Path -LiteralPath $script:GuardPath -PathType Leaf)) {
        $script:GuardMode = 'fallback'
        return
    }
    $script:GuardMode = 'python-guard'
    $tmpRoot = [System.IO.Path]::GetTempPath()
    $tmpDir = [System.IO.Path]::Combine($tmpRoot, ("ps-agent-runner-" + $PID))
    if (-not (Test-Path -LiteralPath $tmpDir)) { [void](New-Item -ItemType Directory -Path $tmpDir -Force) }

    try {
        # --- commands ---
        $execJobs = @($script:Jobs | Where-Object { $_.type -eq 'exec' })
        if ($execJobs.Count -gt 0) {
            $cmds = @()
            foreach ($j in $execJobs) { $cmds += [string]$j.command }
            $cmdsPath = [System.IO.Path]::Combine($tmpDir, 'commands.json')
            $jsonText = ConvertTo-Json -InputObject @($cmds) -Depth 4
            [System.IO.File]::WriteAllText($cmdsPath, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
            $res = Invoke-GuardCli -GuardArgs @('check-batch', $cmdsPath, '--json')
            if ($res -and ($res.ExitCode -eq 0 -or $res.ExitCode -eq 2)) {
                $parsed = $res.Text | ConvertFrom-Json
                $results = @($parsed.results)
                for ($k = 0; $k -lt $execJobs.Count; $k++) {
                    if ($k -ge $results.Count) { continue }
                    $findings = @()
                    foreach ($f in @($results[$k].findings)) {
                        $findings += @{ rule = [string]$f.rule; severity = [string]$f.severity; reason = [string]$f.reason }
                    }
                    Apply-Findings -Job $execJobs[$k] -Findings $findings -Label $execJobs[$k].name
                }
            }
        }
        # --- repo URLs ---
        $cloneJobs = @($script:Jobs | Where-Object { $_.type -eq 'clone' })
        if ($cloneJobs.Count -gt 0) {
            $urls = @()
            foreach ($j in $cloneJobs) { foreach ($r in @($j.repos)) { $urls += [string]$r.url } }
            if ($urls.Count -gt 0) {
                $urlsPath = [System.IO.Path]::Combine($tmpDir, 'urls.txt')
                $uniqueUrls = @($urls | Select-Object -Unique)
                [System.IO.File]::WriteAllLines($urlsPath, [string[]]$uniqueUrls, (New-Object System.Text.UTF8Encoding($false)))
                $res = Invoke-GuardCli -GuardArgs @('validate-clone-list', $urlsPath, '--json')
                if ($res -and ($res.ExitCode -eq 0 -or $res.ExitCode -eq 2)) {
                    $parsed = $res.Text | ConvertFrom-Json
                    $items = @($parsed.items)
                    $verdictByUrl = @{}
                    foreach ($it in $items) { $verdictByUrl[[string]$it.url] = $it }
                    foreach ($job in $cloneJobs) {
                        $findings = New-Object System.Collections.ArrayList
                        $keptRepos = New-Object System.Collections.ArrayList
                        $seenDirs = @{}
                        foreach ($r in @($job.repos)) {
                            $v = $verdictByUrl[[string]$r.url]
                            if ($v -and (-not [bool]$v.ok)) {
                                [void]$findings.Add(@{ rule = 'invalid-repo-url'; severity = 'block'; reason = ([string]$v.reason + " (" + $r.url + ")") })
                                continue
                            }
                            $d = ([string]$r.dir).ToLowerInvariant()
                            if ($seenDirs.ContainsKey($d)) {
                                [void]$findings.Add(@{ rule = 'duplicate-repo-name'; severity = 'warn'; reason = "같은 폴더 이름($($r.dir))을 쓰는 저장소가 둘 이상이라 뒤의 것은 건너뜁니다." })
                            } else {
                                $seenDirs[$d] = $true
                                [void]$keptRepos.Add($r)
                            }
                        }
                        $job.repos = $keptRepos
                        Apply-Findings -Job $job -Findings $findings -Label $job.name
                    }
                }
            }
        }
    } catch {
        # guard malfunction → keep fallback validation results
    } finally {
        try { if (Test-Path -LiteralPath $tmpDir) { Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue } } catch { }
    }
}

# --------------------------------------------------------------------------- #
# Plan output
# --------------------------------------------------------------------------- #
function Get-PlanSummary {
    $execCount = 0; $cloneCount = 0; $repoCount = 0
    foreach ($j in $script:Jobs) {
        if ($j.type -eq 'exec') { $execCount++ }
        else { $cloneCount++; $repoCount += @($j.repos).Count }
    }
    return @{
        total      = $script:Jobs.Count
        exec       = $execCount
        clone      = $cloneCount
        repos      = $repoCount
        blocked    = $script:Blocked.Count
        warnings   = $script:Warnings.Count
        ok         = ($script:Blocked.Count -eq 0)
        guard      = $script:GuardMode
        mode       = $(if ($script:ExecuteMode) { 'execute' } else { 'dry-run' })
        workspaceRoot = $script:WorkspaceRoot
    }
}

function Write-Plan {
    $s = Get-PlanSummary
    if ($script:ExecuteMode) { $modeText = 'EXECUTE (-AcceptRisk)' } else { $modeText = 'DRY-RUN (실행 안 함)' }
    Write-Info ""
    Write-Info "=== ps-agent-runner v$($script:Version) · 검증 리포트 ==="
    Write-Info "모드: $modeText  |  검사 엔진: $($s.guard)"
    Write-WarnMsg $script:IsolationNotice
    Write-Info "작업 폴더: $($s.workspaceRoot)"
    Write-Info "작업 $($s.total)개 (exec $($s.exec) · clone $($s.clone) · 저장소 $($s.repos)개) | 차단 $($s.blocked) · 경고 $($s.warnings)"
    Write-Info ""
    foreach ($j in $script:Jobs) {
        $mark = 'OK   '
        if ($j.verdict -eq 'block') { $mark = 'BLOCK' }
        if ($j.type -eq 'exec') {
            Write-Info ("[{0}] #{1} exec · {2}" -f $mark, ($j.index + 1), $j.name)
            Write-Info ("          shell={0}  timeout={1}s  cwd={2}" -f $j.shell, $j.timeoutSec, $j.cwd)
            $preview = $j.command.Replace("`r", "").Replace("`n", " ⏎ ")
            if ($preview.Length -gt 160) { $preview = $preview.Substring(0, 157) + "..." }
            Write-Info ("          `$ {0}" -f $preview)
        } else {
            Write-Info ("[{0}] #{1} clone · {2}" -f $mark, ($j.index + 1), $j.name)
            Write-Info ("          depth={0}  dest={1}  저장소 {2}개" -f $j.depth, $j.dest, @($j.repos).Count)
            foreach ($r in @($j.repos)) {
                Write-Info ("          - {0}  ->  {1}" -f $r.url, $r.dir)
            }
        }
        Write-Info ""
    }
    if ($script:Blocked.Count -gt 0) {
        Write-ErrMsg "차단된 항목 (실행 전에 반드시 수정·제거하세요):"
        foreach ($b in $script:Blocked) {
            Write-ErrMsg ("   - {0}: [{1}] {2}" -f $b.job, $b.rule, $b.reason)
        }
        Write-Info ""
    }
    if ($script:Warnings.Count -gt 0) {
        Write-WarnMsg "경고 (실행은 가능하나 확인 권장):"
        foreach ($w in $script:Warnings) {
            Write-WarnMsg ("   - {0}: [{1}] {2}" -f $w.job, $w.rule, $w.reason)
        }
        Write-Info ""
    }
    if ($s.ok) {
        Write-Good "검증 통과: 차단된 항목이 없습니다."
    } else {
        Write-ErrMsg "검증 실패: 차단된 항목이 있어 실행하지 않습니다."
    }
}

function Write-PlanJson {
    $s = Get-PlanSummary
    $plan = [ordered]@{
        version       = $script:Version
        mode          = $s.mode
        ok            = $s.ok
        guard         = $s.guard
        isolationNotice = $script:IsolationNotice
        workspaceRoot = $s.workspaceRoot
        summary       = $s
        jobs          = @()
        blocked       = @()
        warnings      = @()
    }
    $jobsOut = @()
    foreach ($j in $script:Jobs) {
        $o = [ordered]@{
            index     = $j.index
            name      = $j.name
            type      = $j.type
            verdict   = $j.verdict
            findings  = @($j.findings)
        }
        if ($j.type -eq 'exec') {
            $o.shell = $j.shell
            $o.command = $j.command
            $o.cwd = $j.cwd
            $o.timeoutSec = $j.timeoutSec
            $o.continueOnError = $j.continueOnError
        } else {
            $o.depth = $j.depth
            $o.dest = $j.dest
            $o.repos = @($j.repos)
            $o.continueOnError = $j.continueOnError
        }
        $jobsOut += $o
    }
    $plan.jobs = $jobsOut
    $plan.blocked = @($script:Blocked)
    $plan.warnings = @($script:Warnings)
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $plan -Depth 8))
}

# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #
function Get-ShellSpec {
    param([string]$ShellName)
    $currProc = $null
    try { $currProc = (Get-Process -Id $PID).Path } catch { $currProc = $null }
    switch ($ShellName) {
        'auto' {
            if ($currProc -and (Test-Path -LiteralPath $currProc)) {
                return @{ File = $currProc; Ext = '.ps1'; Label = [System.IO.Path]::GetFileName($currProc) }
            }
            return (Get-ShellSpec 'pwsh')
        }
        'pwsh' {
            if ($currProc -and ([System.IO.Path]::GetFileName($currProc) -match '^pwsh(\.exe)?$')) {
                return @{ File = $currProc; Ext = '.ps1'; Label = 'pwsh' }
            }
            $c = Get-Command -Name 'pwsh' -ErrorAction SilentlyContinue
            if ($c) { return @{ File = $c.Source; Ext = '.ps1'; Label = 'pwsh' } }
            return $null
        }
        'powershell' {
            $c = Get-Command -Name 'powershell' -ErrorAction SilentlyContinue
            if ($c) { return @{ File = $c.Source; Ext = '.ps1'; Label = 'powershell' } }
            return (Get-ShellSpec 'pwsh')
        }
        'bash' {
            $c = Get-Command -Name 'bash' -ErrorAction SilentlyContinue
            if ($c) { return @{ File = $c.Source; Ext = '.sh'; Label = 'bash' } }
            return $null
        }
        'sh' {
            $c = Get-Command -Name 'sh' -ErrorAction SilentlyContinue
            if ($c) { return @{ File = $c.Source; Ext = '.sh'; Label = 'sh' } }
            return $null
        }
        'python3' {
            $c = Get-Command -Name 'python3' -ErrorAction SilentlyContinue
            if ($c) { return @{ File = $c.Source; Ext = '.py'; Label = 'python3' } }
            return $null
        }
        'python' {
            $c = Get-Command -Name 'python' -ErrorAction SilentlyContinue
            if ($c) { return @{ File = $c.Source; Ext = '.py'; Label = 'python' } }
            return $null
        }
        default { return $null }
    }
}

function Invoke-ScriptProcess {
    param([string]$FileName, [string]$Arguments, [string]$WorkingDir, [int]$TimeoutSec)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.WorkingDirectory = $WorkingDir
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $p = New-Object System.Diagnostics.Process
    $p.StartInfo = $psi
    [void]$p.Start()
    try { $p.StandardInput.Close() } catch { }
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    $ms = [int]($TimeoutSec * 1000)
    if ($ms -lt 1000) { $ms = 1000 }
    $exited = $p.WaitForExit($ms)
    $timedOut = $false
    if (-not $exited) {
        $timedOut = $true
        try { $p.Kill($true) } catch { try { $p.Kill() } catch { } }
        [void]$p.WaitForExit(5000)
    }
    $stdout = ''
    $stderr = ''
    try { if ($outTask.Wait(5000)) { $stdout = [string]$outTask.Result } } catch { }
    try { if ($errTask.Wait(5000)) { $stderr = [string]$errTask.Result } } catch { }
    $code = 124
    if ($exited) {
        try { $code = $p.ExitCode } catch { $code = 1 }
    }
    $p.Dispose()
    return @{ ExitCode = $code; TimedOut = $timedOut; StdOut = $stdout; StdErr = $stderr }
}

function Invoke-ExecJob {
    param($Job, [string]$LogDir, [string]$LogFile)
    $spec = Get-ShellSpec -ShellName ([string]$Job.shell)
    if ($null -eq $spec) {
        return @{ Status = 'failed'; Message = "shell 실행 파일을 찾을 수 없습니다: $($Job.shell)"; ExitCode = 127 }
    }
    if (-not (Test-Path -LiteralPath $Job.cwdPath -PathType Container)) {
        return @{ Status = 'failed'; Message = "작업 폴더(cwd)가 없습니다: $($Job.cwd)"; ExitCode = 1 }
    }
    $safeName = [regex]::Replace([string]$Job.name, '[^A-Za-z0-9_-]', '_')
    if ($safeName.Length -gt 40) { $safeName = $safeName.Substring(0, 40) }
    if ([string]::IsNullOrWhiteSpace($safeName)) { $safeName = 'job' }
    $scriptFile = [System.IO.Path]::Combine($LogDir, ("job-{0:d2}-{1}{2}" -f (($Job.index) + 1), $safeName, $spec.Ext))
    $bom = ($spec.Ext -eq '.ps1')
    $enc = New-Object System.Text.UTF8Encoding($bom)
    [System.IO.File]::WriteAllText($scriptFile, [string]$Job.command, $enc)

    if ($spec.Ext -eq '.ps1') {
        $arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $scriptFile + '"'
    } else {
        $arguments = '"' + $scriptFile + '"'
    }
    $started = Get-Date
    $result = Invoke-ScriptProcess -FileName $spec.File -Arguments $arguments -WorkingDir $Job.cwdPath -TimeoutSec ([int]$Job.timeoutSec)
    $elapsed = [math]::Round(((Get-Date) - $started).TotalSeconds, 2)

    $logText = "`n===== job #$($Job.index + 1) $($Job.name) [$($spec.Label)] (exit=$($result.ExitCode), ${elapsed}s) =====`n--- stdout ---`n$($result.StdOut)`n--- stderr ---`n$($result.StdErr)`n"
    Write-LogLine -LogFile $LogFile -Text $logText

    if ($result.StdOut -and $result.StdOut.Trim().Length -gt 0) {
        foreach ($line in ($result.StdOut.TrimEnd() -split "`r?`n")) { Write-Info "    | $line" }
    }
    if ($result.StdErr -and $result.StdErr.Trim().Length -gt 0) {
        foreach ($line in ($result.StdErr.TrimEnd() -split "`r?`n")) { Write-WarnMsg "    ! $line" }
    }
    if ($result.TimedOut) {
        return @{ Status = 'failed'; Message = "timeout ($($Job.timeoutSec)s)"; ExitCode = 124; Elapsed = $elapsed }
    }
    if ($result.ExitCode -ne 0) {
        return @{ Status = 'failed'; Message = "exit code $($result.ExitCode)"; ExitCode = $result.ExitCode; Elapsed = $elapsed }
    }
    return @{ Status = 'ok'; Message = ''; ExitCode = 0; Elapsed = $elapsed }
}

function Invoke-GitCloneJob {
    param($Job, [string]$LogFile)
    $gitCmd = Get-Command -Name 'git' -ErrorAction SilentlyContinue
    $results = New-Object System.Collections.ArrayList
    foreach ($repo in @($Job.repos)) {
        $target = [System.IO.Path]::Combine([string]$Job.destPath, [string]$repo.dir)
        if (Test-Path -LiteralPath $target) {
            [void]$results.Add(@{ repo = $repo; status = 'skipped'; message = '대상 폴더가 이미 있어 건너뜀' })
            Write-WarnMsg ("    - 건너뜀(이미 있음): {0}" -f $repo.dir)
            continue
        }
        if (-not $gitCmd) {
            [void]$results.Add(@{ repo = $repo; status = 'failed'; message = 'git 실행 파일을 찾을 수 없음' })
            Write-ErrMsg ("    - 실패: git 없음 ({0})" -f $repo.url)
            continue
        }
        $parent = Split-Path -Parent $target
        try {
            if (-not (Test-Path -LiteralPath $parent)) { [void](New-Item -ItemType Directory -Path $parent -Force) }
        } catch {
            [void]$results.Add(@{ repo = $repo; status = 'failed'; message = "폴더 생성 실패: $($_.Exception.Message)" })
            continue
        }
        $cloneArgs = @('clone', '--depth', ([string]$Job.depth), '--no-tags', '--', ([string]$repo.url), $target)
        $started = Get-Date
        $outText = ''
        $code = 1
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $outText = (& $gitCmd.Source @cloneArgs 2>&1 | Out-String)
            $code = $LASTEXITCODE
        } catch {
            $outText = $_.Exception.Message
            $code = 1
        } finally {
            $ErrorActionPreference = $prevEap
        }
        $elapsed = [math]::Round(((Get-Date) - $started).TotalSeconds, 2)
        Write-LogLine -LogFile $LogFile -Text ("`n$ git " + ($cloneArgs -join ' ') + "  (exit=$code, ${elapsed}s)`n" + $outText)
        if ($code -eq 0) {
            [void]$results.Add(@{ repo = $repo; status = 'ok'; message = "$($elapsed)s" })
            Write-Good ("    + 클론 완료: {0} -> {1} ({2}s)" -f $repo.url, $repo.dir, $elapsed)
        } else {
            $tail = ($outText.Trim() -split "`r?`n" | Select-Object -Last 1)
            [void]$results.Add(@{ repo = $repo; status = 'failed'; message = "git exit $code : $tail" })
            Write-ErrMsg ("    - 실패: {0} (git exit {1}) {2}" -f $repo.url, $code, $tail)
        }
    }
    return $results
}

function Invoke-PlanExecution {
    $logDir = [System.IO.Path]::Combine($script:WorkspaceRoot, '.runner-logs', ("run-" + (Get-Date -Format 'yyyyMMdd-HHmmss')))
    if (-not (Test-Path -LiteralPath $logDir)) { [void](New-Item -ItemType Directory -Path $logDir -Force) }
    $logFile = [System.IO.Path]::Combine($logDir, 'run.log')
    Write-Info "실행 로그: $logFile"

    $okCount = 0; $failCount = 0; $skipCount = 0
    foreach ($job in $script:Jobs) {
        Write-Info ""
        if ($job.type -eq 'exec') {
            Write-Info ("▶ #{0} exec · {1}  (shell={2}, timeout={3}s)" -f ($job.index + 1), $job.name, $job.shell, $job.timeoutSec)
        } else {
            Write-Info ("▶ #{0} clone · {1}  (depth={2}, dest={3}, {4}개)" -f ($job.index + 1), $job.name, $job.depth, $job.dest, @($job.repos).Count)
        }
        $jobOk = $true
        if ($job.type -eq 'exec') {
            $r = Invoke-ExecJob -Job $job -LogDir $logDir -LogFile $logFile
            if ($r.Status -eq 'ok') {
                Write-Good ("  ✔ 완료 ({0}s)" -f $r.Elapsed)
            } else {
                $jobOk = $false
                Write-ErrMsg ("  ✘ 실패: {0}" -f $r.Message)
            }
        } else {
            $results = Invoke-GitCloneJob -Job $job -LogFile $logFile
            foreach ($r in $results) {
                if ($r.status -eq 'failed') { $jobOk = $false }
                if ($r.status -eq 'skipped') { $skipCount++ }
            }
            if (@($results | Where-Object { $_.status -eq 'failed' }).Count -eq 0) {
                if (@($results | Where-Object { $_.status -eq 'ok' }).Count -gt 0) { Write-Good ("  ✔ 클론 작업 완료") }
            }
        }
        if ($jobOk) {
            $okCount++
        } else {
            $failCount++
            if (-not $job.continueOnError) {
                Write-ErrMsg "continueOnError=false 이므로 남은 작업을 중단합니다."
                break
            }
        }
    }
    Write-Info ""
    Write-Info "=== 실행 요약 ==="
    Write-Info ("성공 {0} · 실패 {1} · 건너뜀(저장소) {2}" -f $okCount, $failCount, $skipCount)
    if ($failCount -eq 0) {
        Write-Good "모든 작업이 성공했습니다."
        return $script:ExitOk
    }
    Write-ErrMsg "일부 작업이 실패했습니다. 로그를 확인하세요: $logFile"
    return $script:ExitJobFailed
}

# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
function Invoke-Main {
    if ($Help) {
        Show-Usage
        return $script:ExitOk
    }
    $sources = 0
    if (-not [string]::IsNullOrWhiteSpace($JobFile)) { $sources++ }
    if (-not [string]::IsNullOrWhiteSpace($CloneList)) { $sources++ }
    if (-not [string]::IsNullOrWhiteSpace($Exec)) { $sources++ }
    if ($sources -eq 0) {
        Show-Usage
        return $script:ExitUsage
    }
    if ($sources -gt 1) {
        Write-ErrMsg "JobFile · CloneList · Exec 중 하나만 지정하세요."
        return $script:ExitUsage
    }

    $script:ExecuteMode = ([bool]$AcceptRisk) -and (-not [bool]$DryRun)
    if ($AcceptRisk -and $DryRun) {
        Write-WarnMsg "-DryRun 이 함께 지정되어 DRY-RUN 으로 동작합니다."
    }
    $script:StructuralBlocked = New-Object System.Collections.ArrayList
    $script:StructuralWarnings = New-Object System.Collections.ArrayList

    $built = $false
    if (-not [string]::IsNullOrWhiteSpace($JobFile)) {
        $built = Build-PlanFromJobFile -Path $JobFile
    } elseif (-not [string]::IsNullOrWhiteSpace($CloneList)) {
        $built = Build-PlanFromCloneList -Path $CloneList -DestParam $Destination -DepthValue $Depth
    } else {
        $built = Build-PlanFromExec -CommandText $Exec -ShellName $Shell -Timeout $TimeoutSec
    }
    if (-not $built) { return $script:ExitUsage }

    Update-PlanWithGuard
    Sync-Findings

    if ($Json) {
        Write-PlanJson
    } else {
        Write-Plan
    }

    if ($script:Blocked.Count -gt 0) {
        return $script:ExitBlocked
    }
    if (-not $script:ExecuteMode) {
        if (-not $Json) {
            Write-Info ""
            if ($DryRun) {
                Write-WarnMsg "-DryRun 모드입니다. 아무것도 실행하지 않았습니다."
            } else {
                Write-WarnMsg "기본값은 DRY-RUN 입니다. 아무것도 실행하지 않았습니다."
                Write-WarnMsg "실제로 실행하려면 격리 환경(VM / Windows Sandbox / 전용 폴더)에서 -AcceptRisk 를 붙이세요."
                Write-WarnMsg "  예) pwsh ./ps_agent_runner.ps1 $JobFile -AcceptRisk -Isolated"
            }
        }
        return $script:ExitOk
    }

    # ---- execute mode: require isolation confirmation ----
    $isoReasons = @(Test-IsolatedEnvironment)
    if ($Isolated) { $isoReasons += '-Isolated 스위치로 격리 환경 확인' }
    if ($isoReasons.Count -eq 0) {
        if (-not $Json) {
            Write-ErrMsg ""
            Write-ErrMsg "⛔ -AcceptRisk 실행이 거부되었습니다: VM / Windows Sandbox / 전용 폴더(격리 환경)임이 확인되지 않았습니다."
            Write-ErrMsg "   · VM 또는 Windows Sandbox 안에서 실행하면 자동 감지됩니다."
            Write-ErrMsg "   · 격리된 VM/전용 폴더/일회용 PC라면 -Isolated 를 붙여 확인하세요."
        }
        return $script:ExitNotIsolated
    }
    if (-not $Json) {
        Write-Info ""
        Write-Info ("격리 환경 확인: " + ($isoReasons -join ' / '))
        Write-WarnMsg $script:IsolationNotice
        if (-not $DryRun) { Write-Info "⚠ 실행을 시작합니다. 위험 명령은 이미 차단되었지만 결과는 직접 확인하세요." }
    }
    return (Invoke-PlanExecution)
}

try {
    $exitCode = Invoke-Main
    exit $exitCode
} catch {
    Write-ErrMsg ("치명적 오류: " + $_.Exception.Message)
    exit $script:ExitUsage
}
