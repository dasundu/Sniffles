<#
Builds the version for other people: tests, then publish\Sniffles-<version>-setup.exe with .NET inside,
so it runs on any 64-bit Windows 10 or 11 PC. Needs the .NET 10 SDK and Inno Setup 6.

To sign it, pass the thumbprint of a code signing certificate in your Windows certificate store
(a USB token shows up there too):  .\release.ps1 -Thumbprint ABC123...
#>
param([string]$Thumbprint)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

function Find-Tool([string]$Name, [string[]]$Paths) {
    $found = $Paths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $found) { throw "$Name was not found." }
    $found
}
function Invoke-Tool([string]$Exe, [string[]]$Arguments) {
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$(Split-Path $Exe -Leaf) failed with code $LASTEXITCODE." }
}

$dotnet = Find-Tool 'The .NET 10 SDK' (@("$env:LOCALAPPDATA\Microsoft\dotnet", "$env:ProgramFiles\dotnet") |
    Where-Object { Test-Path "$_\sdk\10.*" } | ForEach-Object { "$_\dotnet.exe" })
$inno = Find-Tool 'Inno Setup 6' @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe")
$version = ([xml](Get-Content Directory.Build.props)).Project.PropertyGroup.Version
$app = "$PSScriptRoot\publish\app"
if (Test-Path $app) { Remove-Item $app -Recurse -Force }

# Not one self-extracting file: that unpacks libraries into a temp folder any program can write to, and then
# loads them as administrator.
Invoke-Tool $dotnet @('publish', 'src\Sniffles.App', '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '-o', $app,
    '-p:PublishSingleFile=true', '-p:DebugType=none', '-p:SatelliteResourceLanguages=en', '-nologo', '-v', 'q')
# After building, because some tests need the finished program.
$env:SNIFFLES_APP = $app
Invoke-Tool $dotnet @('test', 'tests\Sniffles.Tests', '-nologo', '-v', 'q')

$innoArguments = @('/Q', "/DAppVersion=$version")
if ($Thumbprint) {
    $signtool = Find-Tool 'signtool (Windows SDK)' @(Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | ForEach-Object FullName)
    $sign = @('sign', '/sha1', $Thumbprint, '/fd', 'SHA256', '/tr', 'http://timestamp.digicert.com', '/td', 'SHA256')
    Invoke-Tool $signtool ($sign + "$app\Sniffles.exe")
    $innoArguments += '/DSign', ('/Srelease=$q' + $signtool + '$q ' + ($sign -join ' ') + ' $f')
}
Invoke-Tool $inno ($innoArguments + 'installer\Sniffles.iss')

$setup = "$PSScriptRoot\publish\Sniffles-$version-setup.exe"
"{0}  {1:N0} MB  signed: {2}" -f $setup, ((Get-Item $setup).Length / 1MB), (Get-AuthenticodeSignature $setup).Status
"SHA256 $((Get-FileHash $setup).Hash)"
