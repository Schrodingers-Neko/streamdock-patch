# Stream Dock Patcher

Point-and-click Windows GUI (`StreamDock-Patcher.cmd`) plus standalone **PowerShell** (`Patch-StreamDock.ps1`) and **Python** (`patch_streamdock.py`) scripts to check, apply, and revert anchor-verified binary patches in `StreamDock.exe`:

- **`region_gate`** — Unlock English (or any language) on mainland China Stream Dock / AJAZZ models.
- **`background_focus`** — Fix the `--RunInBackground` focus-stealing handover bug so secondary background launches do not pop up the Stream Dock window.
- **`k1pro_dropdown`** — Unlock the K1Pro Settings language dropdown override.

Each patch can be toggled independently in the GUI or via `--patches` / `-Patches`.

---

## Quick Start (No Terminal Needed)

1. Download the latest release zip from the [GitHub Releases](https://github.com/Schrodingers-Neko/streamdock-patch/releases/latest) page and extract it.
2. Double-click **`StreamDock-Patcher.cmd`**.
   *(If Windows SmartScreen shows "Windows protected your PC", click **More info → Run anyway** — every file in the zip is readable plain text that you can inspect in Notepad.)*
3. Check the patch(es) you want (for example, language region lock and/or `--RunInBackground` focus fix), click **Apply Selected**, and approve the Administrator (UAC) prompt (if Stream Dock is running, the window will offer to close it for you).
4. Reopen Stream Dock (if you applied the language lock patch, go to **Settings → Language** and choose **English**).

To undo any patch at any time, open **`StreamDock-Patcher.cmd`**, check the patch(es) to undo, and click **Revert Selected**.

---

## CLI Usage (PowerShell & Python)

> **Note:** Close Stream Dock before running `--apply` or `--revert`. Both scripts **automatically prompt for UAC Administrator elevation** when `--apply` / `-Mode Apply` or `--revert` / `-Mode Revert` is run from a non-elevated shell (passing `--no-elevate` / `-NoElevate` disables this for user-writable copies). `--check` / `-Mode Check` runs read-only without UAC.

### PowerShell (`Patch-StreamDock.ps1`, Windows PowerShell 5.1 & PowerShell 7+)

```powershell
# Read-only check for all available patches (no UAC)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Check -All

# Read-only check for the default region_gate patch (backwards-compatible)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Check

# Apply only the --RunInBackground focus-stealing fix
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Apply -Patches background_focus

# Apply both region_gate and background_focus
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Apply -Patches region_gate,background_focus

# Apply region_gate + background_focus via additive flag (backwards-compatible)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Apply -IncludeBackgroundFocus

# Apply all patches (region_gate, k1pro_dropdown, background_focus)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Apply -All

# Revert selected patches (restores exact original bytes without needing .bak)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Revert -All

# Or revert directly from StreamDock.exe.bak
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Mode Revert -FromBackup

# Target a user-writable copy without triggering UAC
pwsh -NoProfile -ExecutionPolicy Bypass -File .\Patch-StreamDock.ps1 -Target D:\Temp\StreamDock.exe -Mode Apply -Patches background_focus -NoElevate
```

### Python (`patch_streamdock.py`, Python 3.10+ stdlib only)

```powershell
# Read-only check for all available patches (default target: C:\Program Files (x86)\StreamDock\StreamDock.exe)
python patch_streamdock.py --check --all

# Read-only check for the default region_gate patch (backwards-compatible)
python patch_streamdock.py --check

# Apply only the --RunInBackground focus-stealing fix
python patch_streamdock.py --apply --patches background_focus

# Apply region_gate and background_focus together
python patch_streamdock.py --apply --patches region_gate,background_focus

# Apply region_gate + optional flags (backwards-compatible)
python patch_streamdock.py --apply --include-k1pro --include-background-focus

# Apply all patches
python patch_streamdock.py --apply --all

# Revert selected patches (restores exact original binary & signature)
python patch_streamdock.py --revert --all

# Or revert directly from StreamDock.exe.bak
python patch_streamdock.py --revert --from-backup

# Target a user-writable copy without triggering UAC
python patch_streamdock.py --target D:\Temp\StreamDock.exe --apply --patches background_focus --no-elevate
```

---

## What It Patches

1. **`region_gate` (default, 1 byte):**
   In `StreamDock::connectToDevice`, `StreamDock.exe` checks whether `SoftwareUUID` is `"Hotspot"` or `"AJAZZ"` (`mov r15b, 1` -> `41 b7 01`), and if so, blocks USB device connections when the app language mismatches the device's regional VID/PID list (mainland China devices reject English and force a switch to Chinese).
   Flipping `41 b7 01` (`0x01`) to `41 b7 00` (`0x00`) bypasses that region-lock check so the device connects normally in any language.

2. **`background_focus` (optional via `--patches background_focus` / `--include-background-focus` / `-IncludeBackgroundFocus`, 2 bytes in `je rel32`):**
   When a second `StreamDock.exe --RunInBackground` instance starts while Stream Dock is already running, `SDApplication::initLocalServer` forwards its command-line arguments over `QLocalSocket` to the primary instance's `StreamDock::restoreWindow(QString)`. Inside `restoreWindow`, the check `if (arg1 != "--RunInBackground")` jumps past the file/URI import block (`je <fallthrough>`), destroys `arg1`, and **falls through directly into `this->showStreamDock()`** instead of returning early — causing the window to pop up and steal focus.
   Retargeting that `je` displacement to the compiler-generated early-return cleanup block inside `restoreWindow` cleanly runs `~QString(&arg1)`, `~QStringList(&args)`, and `~QString(&msg)` before returning — skipping `showStreamDock()` with zero leaks while leaving manual double-click launches (`args.size() <= 1`) and explicit file / `streamdock://` URI handovers completely untouched.

3. **`k1pro_dropdown` (optional via `--patches k1pro_dropdown` / `--include-k1pro` / `-IncludeK1Pro`, 1 byte):**
   In `SDSetting::SDSetting`, if the active device is `"K1Pro"`, the Settings language dropdown is cleared to `"中文"` only (`84 db 74 ??` -> `je` after `K1Pro` comparison).
   Flipping `74` (`je`) to `eb` (`jmp`) skips that override.

---

## Safety Guarantees

- **PE32+ section parsing:** Dynamically locates `.text` and `.rdata` from the PE header instead of assuming hardcoded file offsets or jump displacements.
- **Masked pattern + string-xref + control-flow anchors:** Every candidate byte pattern is accepted only when its surrounding RIP-relative `LEA` instructions and control-flow targets match the expected anchors:
  - `region_gate`: `"AJAZZ"` and `"This device is %1 version..."`
  - `k1pro_dropdown`: `"K1Pro"` and `"中文"`
  - `background_focus`: `"--RunInBackground"`, `"--------- requestType  "`, `";"`, `"://"`, the `args.size() <= 1` `jle` to `showStreamDock()`, matching stack slots and `QString::~QString` IAT entries, and the unique early-return cleanup block jumping to `~QString(&msg)`
- **Fail-closed uniqueness:** If `0` or `>1` verified sites match (e.g., an unsupported future build), the script aborts without modifying disk.
- **Non-clobbering backup:** `StreamDock.exe.bak` is created only if it does not already exist, so repeated runs never overwrite the original signed backup.
- **Idempotent & verified writes:** Re-running `--apply` when already patched (or `--revert` when already unpatched) exits `0` without writing. When writing, the script verifies the exact byte-diff count and offsets, flushes to a sibling temp file, and replaces atomically.
- **Running-process guard:** Refuses to modify a binary that currently has a running `StreamDock.exe` process (and the GUI offers to close it first).

---

## Caveats

- **Code signature:** Modifying `StreamDock.exe` invalidates its Authenticode signature while patched. Reverting the byte changes (or restoring `.bak`) restores the exact original file and valid signature.
- **App updates:** Updating Stream Dock will replace `StreamDock.exe`; re-run the patcher after updating.
- **Permissions:** Writing inside `C:\Program Files (x86)\StreamDock\` requires Administrator privileges, which both scripts and the GUI request automatically via UAC for mutating modes (`--apply` / `-Mode Apply`, `--revert` / `-Mode Revert`) unless `--no-elevate` / `-NoElevate` is passed.

---

## License

Licensed under the [MIT License](LICENSE).
