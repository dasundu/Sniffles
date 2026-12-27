; Built by release.ps1. Installs into Program Files on purpose: other programs can't change files there, so
; malware can't swap Sniffles for something else before it is started as administrator.
#ifndef AppVersion
  #error Run release.ps1, which passes the version.
#endif

[Setup]
AppId={{6B0D6C1E-6E0B-4B53-9C53-0C6E3B7F5A21}
AppName=Sniffles
AppVersion={#AppVersion}
AppPublisher=Dasun Athauda
VersionInfoVersion={#AppVersion}
DefaultDirName={autopf}\Sniffles
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
LicenseFile=..\LICENSE
SetupIconFile=..\src\Sniffles.App\Sniffles.ico
UninstallDisplayIcon={app}\Sniffles.exe
OutputDir=..\publish
OutputBaseFilename=Sniffles-{#AppVersion}-setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern dynamic
CloseApplications=yes
#ifdef Sign
SignTool=release
SignedUninstaller=yes
#endif

[Files]
Source: "..\publish\app\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs
Source: "..\THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
Root: HKLM; Subkey: "Software\Classes\*\shell\Sniffles"; ValueType: string; ValueData: "Check with Sniffles"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\*\shell\Sniffles"; ValueName: "Icon"; ValueType: string; ValueData: "{app}\Sniffles.exe"
Root: HKLM; Subkey: "Software\Classes\*\shell\Sniffles\command"; ValueType: string; ValueData: """{app}\Sniffles.exe"" --check ""%1"""
Root: HKLM; Subkey: "Software\Classes\Directory\shell\Sniffles"; ValueType: string; ValueData: "Check with Sniffles"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\Directory\shell\Sniffles"; ValueName: "Icon"; ValueType: string; ValueData: "{app}\Sniffles.exe"
Root: HKLM; Subkey: "Software\Classes\Directory\shell\Sniffles\command"; ValueType: string; ValueData: """{app}\Sniffles.exe"" --check ""%1"""

[Tasks]
Name: desktopicon; Description: "Put a Sniffles icon on the desktop"

[Icons]
Name: "{autoprograms}\Sniffles"; Filename: "{app}\Sniffles.exe"
Name: "{autodesktop}\Sniffles"; Filename: "{app}\Sniffles.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\Sniffles.exe"; Description: "Say hello to Sniffles"; Flags: nowait postinstall skipifsilent runasoriginaluser
Filename: "{app}\Sniffles.exe"; Parameters: "--resume-watch"; Flags: nowait runasoriginaluser

[Messages]
WelcomeLabel2=This will install [name/ver] on your computer.%n%nIt won't start by itself or run in the background unless you switch on "Keep watch". Right-click any file and choose "Check with Sniffles" to have it looked at.
FinishedLabel=Sniffles is installed. You'll find it in the Start menu whenever your PC feels a bit under the weather.
ConfirmUninstall=Remove Sniffles?%n%nAnything in quarantine stays locked away in its folder. If you want something back, or gone for good, choose No and do that in Sniffles first.

[Code]
function OpenEvent(Access: LongWord; Inherit: Boolean; Name: String): THandle; external 'OpenEventW@kernel32.dll stdcall';
function SetEvent(Event: THandle): Boolean; external 'SetEvent@kernel32.dll stdcall';
function DeleteAppContainerProfile(Name: String): Integer; external 'DeleteAppContainerProfile@userenv.dll stdcall delayload uninstallonly';
function CloseHandle(Handle: THandle): Boolean; external 'CloseHandle@kernel32.dll stdcall';

{ Asks the background watcher to stop, so its file can be replaced or removed. }
procedure StopWatch;
var
  Stop: THandle;
begin
  Stop := OpenEvent(2, False, 'Local\Sniffles.Watch.Stop');
  if Stop <> 0 then
  begin
    SetEvent(Stop);
    CloseHandle(Stop);
    Sleep(1500);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  StopWatch;
  Result := '';
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if Step = usUninstall then
  begin
    StopWatch;
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'Sniffles');
    { Or a later install would think that something else had switched off Keep watch. Quarantine is left alone. }
    DeleteFile(ExpandConstant('{localappdata}\Sniffles\state.json'));
    DeleteFile(ExpandConstant('{localappdata}\Sniffles\asked.json'));
    DeleteFile(ExpandConstant('{localappdata}\Sniffles\known-programs.msix'));
    try DeleteAppContainerProfile('Sniffles.LockedRoom'); except end;
  end;
end;
