#pragma code_page = 65001
#define MyAppName "INTEGRIX"
#define MyAppVersion "0.7.0"
#define MyAppPublisher "BAXTIYOR NAJIMOV"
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
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\dist\installer
OutputBaseFilename=INTEGRIX-Setup-0.7.0
SetupIconFile=..\build\INTEGRIX.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
Uninstallable=yes
VersionInfoVersion=0.7.0.0
VersionInfoProductName=INTEGRIX
VersionInfoDescription=Fayl yaxlitligi va tahdidlar nazorati

[Languages]
Name: "uzbek"; MessagesFile: "compiler:Default.isl"


[Messages]
WelcomeLabel1=INTEGRIX dasturini o‘rnatish ustasiga xush kelibsiz
WelcomeLabel2=Ushbu dastur INTEGRIX’ni kompyuteringizga o‘rnatadi.%n%nDavom etish uchun Keyingi tugmasini bosing.
ButtonNext=Keyingi >
ButtonBack=< Orqaga
ButtonCancel=Bekor qilish
ButtonInstall=O‘rnatish
ButtonFinish=Yakunlash
SelectDirLabel3=INTEGRIX qaysi jildga o‘rnatilsin?
SelectDirBrowseLabel=O‘rnatish uchun boshqa jildni tanlash uchun Ko‘rib chiqish tugmasini bosing.
ReadyLabel1=INTEGRIX’ni o‘rnatishga tayyor
PreparingLabel1=INTEGRIX’ni o‘rnatishga tayyorlanmoqda
InstallingLabel=INTEGRIX o‘rnatilmoqda, kuting.
FinishedHeadingLabel=INTEGRIX o‘rnatish yakunlandi
FinishedLabel=INTEGRIX kompyuteringizga o‘rnatildi. Dasturni hozir ishga tushirishingiz mumkin.
ExitSetupTitle=O‘rnatishdan chiqish
ExitSetupMessage=O‘rnatish yakunlanmagan. Haqiqatan ham chiqmoqchimisiz?

[Tasks]
Name: "desktopicon"; Description: "Ish stolida yorliq yaratish"; GroupDescription: "Qo‘shimcha yorliqlar:"; Flags: unchecked

[Files]
Source: "..\dist\INTEGRIX.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\INTEGRIX"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\INTEGRIX"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[UninstallRun]
; Fon kuzatuvi vazifalari dastur o‘chirilganda ham Windows’da qolib ketmasin.
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""INTEGRIX Fon Kuzatuvi"" /F"; Flags: runhidden; RunOnceId: "RemoveINTEGRIXLogonTask"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""FIM Fon Kuzatuvi"" /F"; Flags: runhidden; RunOnceId: "RemoveLegacyFIMLogonTask"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""FIM Background Monitor"" /F"; Flags: runhidden; RunOnceId: "RemoveLegacyFIMBackgroundTask"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "INTEGRIX dasturini ishga tushirish"; Flags: postinstall nowait skipifsilent

