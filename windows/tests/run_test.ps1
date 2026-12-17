# End to end test: capture sample_program.exe, check the trace, replay it
# into a scratch directory and registry key, then undo everything and replay
# it for real.
#
#   powershell -ExecutionPolicy Bypass -File tests\run_test.ps1 -Bin build\bin\Release

param([string]$Bin = "build\bin\Release")

$ErrorActionPreference = "Stop"
$Bin = (Resolve-Path $Bin).Path
$logfudge = Join-Path $Bin "logfudge.exe"
$sample = Join-Path $Bin "sample_program.exe"
$work = Join-Path $env:TEMP "logfudge-test"
$sandbox = Join-Path $env:TEMP "logfudge-replay"
$trace = Join-Path $env:TEMP "logfudge-test.json"
$testKey = "HKCU:\Software\LogfudgeTest"
$replayKey = "HKCU\Software\LogfudgeReplay"
$failures = 0

function Check($ok, $what) {
    if ($ok) { Write-Host "  ok    $what" }
    else { Write-Host "  FAIL  $what" -ForegroundColor Red; $script:failures++ }
}

function Reset-State {
    Remove-Item -Recurse -Force $work, $sandbox -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $testKey, "HKCU:\Software\LogfudgeReplay" -ErrorAction SilentlyContinue
    New-Item -ItemType Directory $work | Out-Null
    Set-Content -Path (Join-Path $work "old.txt") -Value "delete me"
    New-Item -Path "$testKey\Old" -Force | Out-Null
}

Write-Host "capture"
Reset-State
& $logfudge capture -o $trace -- $sample $work
Check ($LASTEXITCODE -eq 0) "capture exit code"
$t = Get-Content -Raw -Encoding UTF8 $trace | ConvertFrom-Json
$changes = $t.changes
& $logfudge show $trace

function Find-Change($op, $suffix) {
    $changes | Where-Object { $_.op -eq $op -and (($_.path -like "*$suffix") -or ($_.key -like "*$suffix") -or ("$($_.key)\$($_.value)" -like "*$suffix")) }
}

Write-Host "`ntrace contents"
foreach ($f in "app\index.html", "app\blob.bin", "app\config\app.ini", "app\child.txt") {
    Check ((Find-Change "write" $f) -ne $null) "write $f"
}
Check ((Find-Change "mkdir" "\app\config") -ne $null) "mkdir app\config"
Check ((Find-Change "delete" "\old.txt") -ne $null) "delete old.txt"
Check ((Find-Change "write" "staging.ini") -eq $null -and (Find-Change "delete" "staging.ini") -eq $null) "moved temp file left out"
Check ((Find-Change "reg_set" "LogfudgeTest\App\Name") -ne $null) "reg_set App\Name"
Check ((Find-Change "reg_set" "LogfudgeTest\App\Port") -ne $null) "reg_set App\Port"
Check ((Find-Change "reg_delete_key" "LogfudgeTest\Old") -ne $null) "reg_delete_key Old"
Check (($t.processes | Where-Object { $_.exe -like "*cmd.exe" }) -ne $null) "child cmd.exe followed"
$html = Find-Change "write" "app\index.html"
Check ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($html.data)) -eq "<html>hello</html>`n") "html content kept"
$blob = [Convert]::FromBase64String((Find-Change "write" "app\blob.bin").data)
Check ($blob.Length -eq 256 -and $blob[255] -eq 255) "binary content kept"

Write-Host "`nreplay into sandbox"
& $logfudge replay $trace --target-root $sandbox --reg-root $replayKey
Check ($LASTEXITCODE -eq 0) "replay exit code"
$htmlPath = $html.path
$mapped = Join-Path $sandbox ($htmlPath.Substring(0, 1) + $htmlPath.Substring(2))
Check ((Test-Path $mapped) -and ([IO.File]::ReadAllText($mapped) -eq "<html>hello</html>`n")) "sandbox file"
$name = Get-ItemProperty -Path "HKCU:\Software\LogfudgeReplay\HKCU\Software\LogfudgeTest\App" -ErrorAction SilentlyContinue
Check ($name -and $name.Name -eq "sample" -and $name.Port -eq 8080) "sandbox registry"

Write-Host "`nundo, then replay live"
Reset-State
& $logfudge replay $trace -y
Check ($LASTEXITCODE -eq 0) "live replay exit code"
Check ([IO.File]::ReadAllText((Join-Path $work "app\child.txt")).Trim() -eq "from child") "child output restored"
Check (-not (Test-Path (Join-Path $work "old.txt"))) "old.txt deleted again"
Check (-not (Test-Path "$testKey\Old")) "Old key deleted again"
Check ((Get-ItemProperty "$testKey\App").Name -eq "sample") "registry value restored"
Check (([IO.File]::ReadAllBytes((Join-Path $work "app\blob.bin"))).Length -eq 256) "binary file restored"

Remove-Item -Recurse -Force $work, $sandbox, $trace -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $testKey, "HKCU:\Software\LogfudgeReplay" -ErrorAction SilentlyContinue

if ($failures) { Write-Host "`n$failures check(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "`nall checks passed"
