# Extra smoke test with real Windows tools: cmd builtins, copy, reg.exe, PowerShell (.NET)
param([string]$Bin)
$ErrorActionPreference = "Stop"
$lf = Join-Path (Resolve-Path $Bin).Path "logfudge.exe"
$d = Join-Path $env:TEMP "lf-smoke"
Remove-Item -Recurse -Force $d -ErrorAction SilentlyContinue
& $lf capture -o "$env:TEMP\smoke1.json" -- cmd.exe /c "mkdir $d & echo hi> $d\a.txt & copy $d\a.txt $d\b.txt & move $d\b.txt $d\c.txt & reg add HKCU\Software\LogfudgeSmoke /v v /d 1 /f & del $d\a.txt"
& $lf show "$env:TEMP\smoke1.json"
& $lf capture -o "$env:TEMP\smoke2.json" -- powershell.exe -NoProfile -Command "Set-Content -Path $d\ps.txt -Value 'from powershell'; New-Item -Path HKCU:\Software\LogfudgeSmokePs -Force | Out-Null; Set-ItemProperty -Path HKCU:\Software\LogfudgeSmokePs -Name x -Value 5"
& $lf show "$env:TEMP\smoke2.json"
$t1 = Get-Content -Raw "$env:TEMP\smoke1.json" | ConvertFrom-Json
$t2 = Get-Content -Raw "$env:TEMP\smoke2.json" | ConvertFrom-Json
$fail = 0
function C($ok, $m) { if ($ok) { "  ok    $m" } else { "  FAIL  $m"; $script:fail++ } }
C ($t1.changes | ? { $_.op -eq "write" -and $_.path -like "*\c.txt" }) "cmd copy+move"
C ($t1.changes | ? { $_.op -eq "reg_set" -and $_.key -like "*LogfudgeSmoke" }) "reg.exe add"
C (-not ($t1.changes | ? { $_.path -like "*\a.txt" -and $_.op -eq "write" })) "deleted temp file left out"
C (-not ($t1.changes | ? { $_.path -like "*\b.txt" })) "copied then moved file left out"
C ($t2.changes | ? { $_.op -eq "write" -and $_.path -like "*\ps.txt" }) "powershell Set-Content"
C ($t2.changes | ? { $_.op -eq "reg_set" -and $_.key -like "*LogfudgeSmokePs" -and $_.value -eq "x" }) "powershell registry"
Remove-Item -Recurse -Force $d, HKCU:\Software\LogfudgeSmoke, HKCU:\Software\LogfudgeSmokePs -ErrorAction SilentlyContinue
if ($fail) { exit 1 }
