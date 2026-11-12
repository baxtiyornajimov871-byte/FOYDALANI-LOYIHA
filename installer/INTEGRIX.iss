#define MyAppName "INTEGRIX"
#define MyAppVersion "0.6.0"
#define MyAppPublisher "INTEGRIX"
#define MyAppExeName "INTEGRIX.exe"

[Setup]
AppId={{8B7A0F64-7C22-4A3C-91A5-4F9D0E7C6A31}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\INTEGRIX
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\dist\installer
OutputBaseFilename=INTEGRIX-Setup-0.6.0
SetupIconFile=..\build\INTEGRIX.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
Uninstallable=yes
VersionInfoVersion=0.6.0.0
VersionInfoProductName=INTEGRIX
VersionInfoDescription=Secure file integrity and threat monitoring

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\INTEGRIX.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\INTEGRIX"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\INTEGRIX"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch INTEGRIX"; Flags: postinstall nowait skipifsilent

[UninstallDelete]
; User audit data and DPAPI keys are intentionally preserved on uninstall.
