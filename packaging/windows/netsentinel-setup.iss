; NetSentinel Inno Setup Installer Script
; Produces dist\NetSentinel-Windows-Setup.exe
; Build on Windows with: iscc /DAppVersion=14.0.5 packaging\windows\netsentinel-setup.iss

#ifndef AppVersion
  #define AppVersion "14.0.5"
#endif

#define AppName "NetSentinel"
#define AppPublisher "NetSentinel Contributors"
#define AppURL "https://github.com/ABHISHEK14677/NetSentinel"
#define AppExeName "NetSentinel.exe"

[Setup]
AppId={{8F4C7A9E-3E1B-4D28-9C4A-5B6E2A1D0E91}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
AllowNoIcons=yes
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=NetSentinel-Windows-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
; Normal-user installation by default; elevation is requested only when needed for firewall rules
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ChangesEnvironment=yes
UninstallDisplayIcon={app}\{#AppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "addtopath"; Description: "Add NetSentinel CLI to user PATH"; GroupDescription: "CLI Integration:"
Name: "desktopicon"; Description: "Create a desktop shortcut for NetSentinel Dashboard Server"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\..\dist\{#AppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\dist\netsentinel-windows-amd64.exe"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\.env.example"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\docs\WINDOWS.md"; DestDir: "{app}\docs"; Flags: ignoreversion

[Icons]
Name: "{group}\NetSentinel UI"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{group}\NetSentinel CLI (PowerShell)"; Filename: "powershell.exe"; Parameters: "-NoExit -Command ""& '{app}\netsentinel-windows-amd64.exe' --help"""; WorkingDir: "{app}"
Name: "{group}\NetSentinel Server (0.0.0.0:8000)"; Filename: "{app}\netsentinel-windows-amd64.exe"; Parameters: "serve --host 0.0.0.0 --port 8000"; WorkingDir: "{app}"
Name: "{group}\NetSentinel Doctor Diagnostics"; Filename: "powershell.exe"; Parameters: "-NoExit -Command ""& '{app}\netsentinel-windows-amd64.exe' doctor"""; WorkingDir: "{app}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NetSentinel UI"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Registry]
; Add {app} to user PATH when selected; user data (%APPDATA%\NetSentinel and %LOCALAPPDATA%\NetSentinel) is preserved across upgrades/uninstalls
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath('{app}')

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Param + ';', ';' + OrigPath + ';') = 0;
end;

[Run]
Filename: "{app}\{#AppExeName}"; Parameters: "version"; Flags: runhidden waituntilterminated
