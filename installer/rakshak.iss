; Inno Setup installer script for RAKSHAK for Windows.
; Compile with: iscc installer\rakshak.iss
; Requires dist\RAKSHAK\ produced by build.ps1.

#define MyAppName "RAKSHAK"
#define MyAppVersion "0.3.0"
#define MyAppPublisher "RAKSHAK Security"
#define MyAppExeName "RAKSHAK.exe"

[Setup]
AppId={{8F5E3B71-3F5D-4B46-A968-8B4A0C3C5E99}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=admin
OutputDir=..\dist\installer
OutputBaseFilename=RAKSHAK-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\rakshak\ui\rakshak.ico
UninstallDisplayIcon={app}\{#MyAppExeName}

[Files]
Source: "..\dist\RAKSHAK\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\rakshak\rules\sysmon-config.xml"; DestDir: "{commonappdata}\RAKSHAK"; Flags: ignoreversion

[Dirs]
Name: "{commonappdata}\RAKSHAK"; Permissions: admins-full system-full
Name: "{commonappdata}\RAKSHAK\quarantine"; Permissions: admins-full system-full
Name: "{commonappdata}\RAKSHAK\sigma"; Permissions: admins-full system-full

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"; Flags: unchecked

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent
