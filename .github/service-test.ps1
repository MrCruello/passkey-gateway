# Installs the real service on a throwaway Windows machine and checks it.
param([string]$Exe)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$Exe = (Resolve-Path $Exe).Path
$data = "$env:ProgramData\PasskeyGateway"

function Check($what, $ok) {
  if (-not $ok) {
    Get-Content "$data\gateway.log" -ErrorAction SilentlyContinue | Out-Host
    throw "FAILED: $what"
  }
  Write-Host "ok   $what"
}
function Status($hostname) {
  curl.exe -s -o NUL -w '%{http_code}' -H "Host: $hostname" http://127.0.0.1:7000/login
}

function SetupRefuses($why) {
  $PSNativeCommandUseErrorActionPreference = $false
  $out = (& $Exe setup -auth-url https://auth.example.com 2>&1) -join "`n"
  Check "setup refuses: $why (it said: $out)" ($LASTEXITCODE -ne 0 -and $out -match $why)
}

# Any user can create folders in ProgramData before setup runs.
$planted = "$env:TEMP\planted"
New-Item -ItemType Directory $planted | Out-Null
$before = (Get-Acl $planted).Sddl
New-Item -ItemType Junction -Path $data -Target $planted | Out-Null
SetupRefuses 'link to another folder'
Check 'the folder behind the link is unchanged' (-not (Get-ChildItem $planted) -and (Get-Acl $planted).Sddl -eq $before)
(Get-Item $data).Delete()

New-Item -ItemType Directory $data | Out-Null
icacls.exe $data /setowner 'NT AUTHORITY\LOCAL SERVICE' | Out-Null
SetupRefuses 'belongs to another user'
Check 'nothing was written to it' (-not (Get-ChildItem $data))
Remove-Item $data

# An empty folder of one's own is fine.
$own = "$env:ProgramData\PasskeyGatewayOwn"
New-Item -ItemType Directory $own | Out-Null
& $Exe setup -data $own -auth-url https://auth.example.com | Out-Null
$who = (Get-Acl "$own\gateway.db").Access | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique
Check 'an existing folder gets the same protection' (($who -join ',') -match '^BUILTIN\\Administrators,NT AUTHORITY\\SYSTEM,(NT SERVICE\\PasskeyGateway|S-1-5-80-[\d-]+)$')

$out = (& $Exe setup -auth-url https://auth.example.com) -join "`n"
Check 'setup prints an enrollment link' ($out -match 'https://auth\.example\.com/enroll#[\w-]{43}')

& $Exe install
$svc = Get-CimInstance Win32_Service -Filter "Name='PasskeyGateway'"
Check 'service is running' ($svc.State -eq 'Running')
Check 'service starts with Windows' ($svc.StartMode -eq 'Auto')
Check 'service uses its own account' ($svc.StartName -eq 'NT SERVICE\PasskeyGateway')
Check 'service runs from Program Files' ($svc.PathName -like "*$env:ProgramFiles\PasskeyGateway\passkey-gateway.exe*")
Check 'sign-in page answers' ((Status 'auth.example.com') -eq '200')
Check 'other hostnames are refused' ((Status 'evil.example.com') -eq '421')

foreach ($path in $data, "$data\gateway.db", "$data\gateway.log") {
  $who = (Get-Acl $path).Access | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique
  Check "only the expected accounts can open $path" (($who -join ',') -eq 'BUILTIN\Administrators,NT AUTHORITY\SYSTEM,NT SERVICE\PasskeyGateway')
}

$out = (& $Exe recover-admin) -join "`n"
Check 'recovery works while the service runs' ($out -match '/enroll#[\w-]{43}')

& $Exe stop
Check 'service stops' ((Get-Service PasskeyGateway).Status -eq 'Stopped')
& $Exe start
Check 'service starts again' ((Status 'auth.example.com') -eq '200')
& $Exe install
Check 'installing again updates and restarts it' ((Status 'auth.example.com') -eq '200')
& $Exe uninstall
Check 'service is removed' (-not (Get-Service PasskeyGateway -ErrorAction SilentlyContinue))
Check 'data is kept' (Test-Path "$data\gateway.db")
