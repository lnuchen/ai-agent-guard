#Requires -Version 5.1
<#
.SYNOPSIS
  AI Guard - Windows 安裝程式

.DESCRIPTION
  請用「以系統管理員身分執行」開啟 PowerShell，然後：
      Set-ExecutionPolicy -Scope Process Bypass
      .\install\windows\install.ps1

  （第一行只對這一個視窗有效，關掉視窗就恢復，不會降低系統設定。）

.PARAMETER NoClaude              不安裝 Claude Code 控制檔
.PARAMETER NoCodex               不安裝 Codex 控制檔
.PARAMETER NoGuardian            不安裝背景巡檢
.PARAMETER NoAgentRules          不在 CLAUDE.md / AGENTS.md 加入安全守則
.PARAMETER WithCodexDenyProfile  （選用）安裝 Codex「禁讀憑證」權限設定檔
.PARAMETER FixCodexConfig        自動註解 config.toml 裡與系統規範衝突的設定（會先備份）
.PARAMETER DryRun                只列出會做的事
#>
[CmdletBinding()]
param(
  [switch]$NoClaude,
  [switch]$NoCodex,
  [switch]$NoGuardian,
  [switch]$NoAgentRules,
  [switch]$WithCodexDenyProfile,
  [switch]$FixCodexConfig,
  [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
# Force UTF-8 in child Python processes even when invoked through redirected cp950 output.
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
function Step($msg) { Write-Host "`n> $msg" -ForegroundColor Cyan }
function Say($msg)  { Write-Host "  $msg" }
function Fail($msg) { Write-Host "`nX $msg" -ForegroundColor Red; exit 1 }
function Do-It([scriptblock]$Action, [string]$Label) {
  if ($DryRun) { Write-Host "  [dry-run] $Label" } else { & $Action }
}
# Windows PowerShell 5.1 turns anything a native program writes to stderr into an error,
# which 'Stop' would make fatal. Run native tools with 'Continue' and return the exit code.
function Invoke-Native([string]$Exe, [string[]]$ArgList, [switch]$Quiet) {
  $prev = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    if ($Quiet) { & $Exe @ArgList 2>&1 | Out-Null } else { & $Exe @ArgList 2>&1 | ForEach-Object { "$_" } | Write-Host }
  } finally { $ErrorActionPreference = $prev }
  return $LASTEXITCODE
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Fail '請用「以系統管理員身分執行」開啟 PowerShell 再執行這個安裝程式。'
}

$Repo        = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$InstallDir  = Join-Path $env:ProgramData 'AIGuard'
$ClaudeDir   = Join-Path $env:ProgramFiles 'ClaudeCode'
$CodexDir    = Join-Path $env:ProgramData 'OpenAI\Codex'
$UserCodex   = Join-Path $env:USERPROFILE '.codex'
$UserClaude  = Join-Path $env:USERPROFILE '.claude'
$Helpers     = Join-Path $Repo 'install\common\helpers.py'
$TaskName    = 'AIGuard Guardian'

function Find-Python {
  # Do not execute interpreters discovered via user PATH at administrator privilege.
  # Only consider machine-wide official CPython under Program Files.
  $root = $env:ProgramFiles
  foreach ($dir in (Get-ChildItem -LiteralPath $root -Directory -Filter 'Python3*' |
                    Sort-Object Name -Descending)) {
    $candidate = Join-Path $dir.FullName 'python.exe'
    if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
        (Test-Path -LiteralPath $candidate -PathType Leaf)) {
      $item = Get-Item -LiteralPath $candidate
      if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { return $item.FullName }
    }
  }
  return $null
}

Step '檢查環境'
$Python = Find-Python
if (-not $Python) {
  Fail '找不到 Program Files 內的系統級 Python 3。請從 python.org 安裝並選取 Install for all users（避免信任可由一般使用者修改的 Python）。'
}
if ((Invoke-Native $Python @('-I', '-S', '-c', 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)') -Quiet) -ne 0) {
  Fail "Python 版本太舊（需要 3.9 以上）：$Python"
}
$PythonW = Join-Path (Split-Path $Python) 'pythonw.exe'
if (-not (Test-Path $PythonW)) { $PythonW = $Python }
Say "Python：$Python"

Step '檢查設定檔格式與規則測試'
$jsonFiles = @((Join-Path $Repo 'policy\policy.json'),
               (Join-Path $Repo 'claude-code\managed-settings.d\50-ai-guard.windows.json'),
               (Join-Path $Repo 'codex\hooks.windows.json'))
if ((Invoke-Native $Python @('-I', '-S', (Join-Path $Repo 'guard\guard.py'), '--validate-policy')) -ne 0) { Fail 'AI Guard 政策結構錯誤。' }
if ((Invoke-Native $Python (@($Helpers, 'check-json') + $jsonFiles)) -ne 0) { Fail '設定檔格式錯誤，停止安裝。' }
if ((Invoke-Native $Python @($Helpers, 'check-toml', (Join-Path $Repo 'codex\requirements.toml'), (Join-Path $Repo 'codex\optional\requirements.strict.windows.toml'))) -ne 0) { Fail 'Codex TOML 格式錯誤。' }
if ((Invoke-Native $Python @('-m', 'unittest', 'discover', '-s', (Join-Path $Repo 'tests')) -Quiet) -ne 0) {
  Fail "內建測試沒有通過，為了安全先停止安裝。請執行：`"$Python`" -m unittest discover -s tests -v 查看原因。"
}
Say '測試通過'

Step '檢查會不會覆蓋到別人的設定'
if (-not $NoCodex) {
  foreach ($f in @((Join-Path $CodexDir 'requirements.toml'), (Join-Path $CodexDir 'hooks.json'))) {
    if ((Test-Path $f) -and -not (Select-String -Path $f -Pattern 'AI Guard' -Quiet)) {
      Fail "$f 已經存在而且不是 AI Guard 的（可能是公司裝的）。請手動合併，或加上 -NoCodex。"
    }
  }
  $UserConfig = Join-Path $UserCodex 'config.toml'
  if (Test-Path $UserConfig) {
    if ((Invoke-Native $Python @($Helpers, 'codex-conflicts', $UserConfig)) -eq 3) {
      Say '上面這些 Codex 設定會和新的權限規範衝突。'
      $fix = $FixCodexConfig
      if (-not $fix) {
        $ans = Read-Host '  要我先備份，再把這幾行註解掉嗎？[y/N]'
        $fix = $ans -match '^[Yy]'
      }
      if ($fix) { Do-It { Invoke-Native $Python @($Helpers, 'codex-fix', $UserConfig) | Out-Null } 'codex-fix' }
      else { Fail '請自行處理上面幾行，或重新執行並加上 -FixCodexConfig（或 -NoCodex）。' }
    }
  }
}
Say '檢查完成'

Step '安裝核心檔案'
Do-It {
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  foreach ($f in @('guard\guard.py', 'guard\guardian.py', 'policy\policy.json', 'agent-instructions\SECURITY-RULES.md')) {
    Copy-Item -Force (Join-Path $Repo $f) $InstallDir
  }
  # 用 %USERPROFILE% 代替實際路徑，讓 .cmd 保持純英文字元（使用者名稱可能是中文）
  $pyForCmd = $Python
  if ($pyForCmd.StartsWith($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase)) {
    $pyForCmd = '%USERPROFILE%' + $pyForCmd.Substring($env:USERPROFILE.Length)
  }
  $enc = New-Object System.Text.ASCIIEncoding
  if ($pyForCmd -match '[^\x00-\x7F]') { $enc = [System.Text.Encoding]::Default }
  [IO.File]::WriteAllText((Join-Path $InstallDir 'guard.cmd'),
    "@echo off`r`n`"$pyForCmd`" -I -S `"%~dp0guard.py`" %*`r`n", $enc)
  [IO.File]::WriteAllText((Join-Path $InstallDir 'aiguard.cmd'),
    "@echo off`r`n`"$pyForCmd`" -I -S `"%~dp0guardian.py`" %*`r`n", $enc)
  # 只有系統管理員與 SYSTEM 能修改，一般使用者（含 AI 代理）只能讀取執行
  if ((Invoke-Native 'icacls.exe' @($InstallDir, '/inheritance:r', '/grant:r',
       '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX') -Quiet) -ne 0) {
    Fail '無法保護核心檔案 ACL。停止安裝。'
  }
} "copy core files to $InstallDir"
$Managed = @('guard.py', 'guardian.py', 'policy.json', 'guard.cmd', 'aiguard.cmd') | ForEach-Object { Join-Path $InstallDir $_ }

if (-not $NoClaude) {
  Step '安裝 Claude Code 系統規範'
  $dest = Join-Path $ClaudeDir 'managed-settings.d\50-ai-guard.json'
  Do-It {
    New-Item -ItemType Directory -Force -Path (Split-Path $dest) | Out-Null
    Copy-Item -Force (Join-Path $Repo 'claude-code\managed-settings.d\50-ai-guard.windows.json') $dest
  } "copy to $dest"
  $Managed += $dest
}

if (-not $NoCodex) {
  Step '安裝 Codex 系統規範與 hooks'
  Do-It {
    New-Item -ItemType Directory -Force -Path $CodexDir | Out-Null
    $req = 'codex\requirements.toml'
    if ($WithCodexDenyProfile) { $req = 'codex\optional\requirements.strict.windows.toml' }
    Copy-Item -Force (Join-Path $Repo $req) (Join-Path $CodexDir 'requirements.toml')
    Copy-Item -Force (Join-Path $Repo 'codex\hooks.windows.json') (Join-Path $CodexDir 'hooks.json')
  } "copy to $CodexDir"
  $Managed += (Join-Path $CodexDir 'requirements.toml'), (Join-Path $CodexDir 'hooks.json')
  # Remove only the previous AI Guard optional managed defaults on upgrade.
  $mc = Join-Path $UserCodex 'managed_config.toml'
  if ((Test-Path $mc) -and (Select-String -Path $mc -Pattern 'AI Guard' -Quiet)) {
    Do-It { Remove-Item -LiteralPath $mc -Force } "remove legacy $mc"
  }
}

Step '記錄檔案指紋（之後用來偵測竄改）'
Do-It {
  $tmp = [IO.Path]::GetTempFileName()
  if ((Invoke-Native $Python (@($Helpers, 'manifest', $tmp) + $Managed)) -ne 0) { Fail '無法寫入檔案指紋。' }
  Copy-Item -Force $tmp (Join-Path $InstallDir 'manifest.json')
  Remove-Item $tmp
} 'write manifest.json'

if (-not $NoAgentRules) {
  Step '在 AI 工具的全域指示中加入安全守則'
  $block = Join-Path $Repo 'agent-instructions\SECURITY-RULES.md'
  if (-not $NoClaude -and (Test-Path $UserClaude)) {
    Do-It { Invoke-Native $Python @($Helpers, 'agent-rules', 'add', (Join-Path $UserClaude 'CLAUDE.md'), $block) | Out-Null } 'CLAUDE.md'
  }
  if (-not $NoCodex -and (Test-Path $UserCodex)) {
    Do-It { Invoke-Native $Python @($Helpers, 'agent-rules', 'add', (Join-Path $UserCodex 'AGENTS.md'), $block) | Out-Null } 'AGENTS.md'
  }
}

Step '加入 aiguard 指令到你的 PATH'
Do-It {
  $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
  if (-not $userPath) { $userPath = '' }
  if (($userPath -split ';') -notcontains $InstallDir) {
    [Environment]::SetEnvironmentVariable('Path', ($userPath.TrimEnd(';') + ';' + $InstallDir).TrimStart(';'), 'User')
  }
} 'add to user PATH'
Say '重新開啟終端機後可輸入：aiguard status / aiguard selftest / aiguard log'

Step '建立基準（目前已有的 MCP、開機項目都視為你已知道的，不會通知）'
Do-It { Invoke-Native $Python @((Join-Path $InstallDir 'guardian.py'), 'baseline', '--initialize') | Out-Null } 'guardian baseline'

if (-not $NoGuardian) {
  Step '安裝背景巡檢（每小時一次，有新狀況才通知）'
  Do-It {
    $action = New-ScheduledTaskAction -Execute $PythonW -Argument "-I -S `"$InstallDir\guardian.py`" run"
    $atLogon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
    $hourly = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
      -ExecutionTimeLimit (New-TimeSpan -Minutes 5)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger @($atLogon, $hourly) `
      -Principal $taskPrincipal -Settings $settings -Description 'AI Guard 背景巡檢' -Force | Out-Null
  } "register scheduled task '$TaskName'"
}

Step '自我檢查'
if (-not $DryRun) {
  if ((Invoke-Native $Python @((Join-Path $InstallDir 'guardian.py'), 'selftest')) -ne 0) {
    Fail '自我檢查失敗。請修復並重新安裝，勿視為已受保護。'
  }
}

if ($DryRun) { Write-Host "`n（DryRun：以上只是預覽，沒有做任何變更）"; exit 0 }
Write-Host @'

安裝完成。接下來：
  1. 完全關掉再重開 Claude Code（含桌面版）與 Codex，讓新規範生效。
  2. Claude Code 裡輸入 /status，「Setting sources」應出現 Enterprise managed settings。
  3. Codex 第一次啟動若詢問是否信任新的 hook，輸入 /hooks 檢視後信任一次即可。
  4. Muse、ChatGPT dots、iPhone 是雲端／手機設定，照 docs\ 裡的指南做一次。
  5. 想看 AI 被問過或擋過什麼：aiguard log；巡檢報告：aiguard status。
'@ -ForegroundColor Green
