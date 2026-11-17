# INTEGRIX Windows release packaging

The supported release target is 64-bit Windows 10/11 with 64-bit Python 3.13 for building.

## Build

Open PowerShell in the repository root:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\build_windows.ps1
```

The script installs the project and development dependencies, runs the full pytest suite, creates the INTEGRIX icon, builds the portable `dist\INTEGRIX.exe`, and builds the required `dist\installer\INTEGRIX-Setup-0.7.0.exe`. If Inno Setup 6 is missing, the full release build fails instead of silently reporting success.

To explicitly skip tests (not recommended):

```powershell
.\scripts\build_windows.ps1 -SkipTests
```

A build with tests skipped is not a verified release. To create only the portable executable, pass `-SkipInstaller`.

## Installer privilege model

The installer is per-user and installs under `%LOCALAPPDATA%\Programs\INTEGRIX`. It does not require administrator elevation. The app runs as the signed-in user (`asInvoker`); it does not silently bypass Windows UAC or grant itself administrator rights. INTEGRIX automatically hardens its own private data directory and key files. Access to protected Windows/system folders may still require an administrator to approve elevation or choose a user-accessible folder.

Uninstall intentionally preserves the existing `%LOCALAPPDATA%\FIM` data directory. The database event guard is bound to its absolute path, and the DPAPI keys are bound to the Windows user profile; moving or deleting that directory without a dedicated migration/backup can make trusted history unrecoverable.

## Release validation still required

Run the installer on a clean Windows 11 x64 account. Verify first launch, file monitoring, background worker, logon task creation/removal, encrypted backup/restore, DPAPI, ACLs, uninstall/reinstall and preservation of the user's audit data. Sign the EXE and installer with a trusted code-signing certificate before public distribution; unsigned binaries may trigger SmartScreen warnings.
