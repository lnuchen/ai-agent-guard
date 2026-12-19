#Requires -Version 5.1
<#
.SYNOPSIS
  AI Guard - Windows 解除安裝程式（請用系統管理員身分執行）
      .\install\windows\uninstall.ps1          # 移除，保留紀錄
      .\install\windows\uninstall.ps1 -Purge   # 連同紀錄與巡檢狀態一起刪除
#>
[CmdletBinding()]
param([switch]$Purge)
$ErrorActionPreference = 'Continue'

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  Write-Host '請用「以系統管理員身分執行」開啟 PowerShell。' -ForegroundColor Red; exit 1
}

$Repo       = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$InstallDir = Join-Path $env:ProgramData 'AIGuard'
$CodexDir   = Join-Path $env:ProgramData 'OpenAI\Codex'
$Helpers    = Join-Path $Repo 'install\common\helpers.py'
$Python = $null
foreach ($dir in (Get-ChildItem -LiteralPath $env:ProgramFiles -Directory -Filter 'Python3*' | Sort-Object Name -Descending)) {
  $candidate = Join-Path $dir.FullName 'python.exe'
  if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
      (Test-Path -LiteralPath $candidate -PathType Leaf)) {
    $item = Get-Item -LiteralPath $candidate
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) { $Python = $item.FullName; break }
  }
}
if (-not $Python) {
  Write-Host '找不到系統級 Python；先安裝可信的 Python，再解除安裝，才能復原使用者設定。' -ForegroundColor Red
  exit 1
}

Write-Host '> 停止背景巡檢'
Unregister-ScheduledTask -TaskName 'AIGuard Guardian' -Confirm:$false -ErrorAction SilentlyContinue

Write-Host '> 移除系統規範與核心檔案'
Remove-Item -Force -ErrorAction SilentlyContinue (Join-Path $env:ProgramFiles 'ClaudeCode\managed-settings.d\50-ai-guard.json')
foreach ($f in @((Join-Path $CodexDir 'requirements.toml'), (Join-Path $CodexDir 'hooks.json'),
                 (Join-Path $env:USERPROFILE '.codex\managed_config.toml'))) {
  if ((Test-Path $f) -and (Select-String -Path $f -Pattern 'AI Guard' -Quiet)) { Remove-Item -Force $f }
}
if (Test-Path $InstallDir) { Remove-Item -Recurse -Force $InstallDir }

Write-Host '> 從 PATH 移除 aiguard'
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath) {
  $kept = ($userPath -split ';') | Where-Object { $_ -and ($_ -ne $InstallDir) }
  [Environment]::SetEnvironmentVariable('Path', ($kept -join ';'), 'User')
}

Write-Host '> 移除 AI 工具全域指示中的安全守則'
if ($Python) {
  $pyArgs = @('-I', '-S')
  & $Python @pyArgs $Helpers agent-rules remove (Join-Path $env:USERPROFILE '.claude\CLAUDE.md')
  & $Python @pyArgs $Helpers agent-rules remove (Join-Path $env:USERPROFILE '.codex\AGENTS.md')
  & $Python @pyArgs $Helpers codex-unfix (Join-Path $env:USERPROFILE '.codex\config.toml')
}

$state = Join-Path $env:LOCALAPPDATA 'AIGuard'
if ($Purge) { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $state; Write-Host '  已刪除紀錄與巡檢狀態' }
else { Write-Host "  紀錄保留在 $state（要一起刪除請加 -Purge）" }
Write-Host '已解除安裝。請重開 Claude Code 與 Codex。' -ForegroundColor Green
