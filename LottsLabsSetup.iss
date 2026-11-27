#ifndef AppVersion
  #define AppVersion "0.6.0"
#endif
#ifndef DownloadUrl
  #define DownloadUrl ""
#endif

[Setup]
AppId={{A2E93E10-7DA5-4A40-84D4-F6F1F18CE113}
AppName=Lotts Labs
AppVersion={#AppVersion}
AppPublisher=Lotts Labs
AppPublisherURL={#DownloadUrl}
DefaultDirName={localappdata}\Programs\Lotts Labs
DefaultGroupName=Lotts Labs
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
MinVersion=10.0.10240
OutputDir=dist
OutputBaseFilename=LottsLabsSetup-{#AppVersion}-x64
SetupIconFile=assets\sentinel.ico
UninstallDisplayIcon={app}\lotts-labs.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
Source: "target\release\lotts-labs.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "assets\sentinel.ico"; DestDir: "{app}"; DestName: "lotts-labs.ico"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Lotts Labs"; Filename: "{app}\lotts-labs.exe"; WorkingDir: "{app}"; IconFilename: "{app}\lotts-labs.ico"
Name: "{autodesktop}\Lotts Labs"; Filename: "{app}\lotts-labs.exe"; WorkingDir: "{app}"; IconFilename: "{app}\lotts-labs.ico"; Tasks: desktopicon
Name: "{userstartup}\Lotts Labs Widget"; Filename: "{app}\lotts-labs.exe"; Parameters: "--compact"; WorkingDir: "{app}"; IconFilename: "{app}\lotts-labs.ico"

[Run]
Filename: "{app}\lotts-labs.exe"; Description: "Launch Lotts Labs"; Flags: postinstall nowait skipifsilent
