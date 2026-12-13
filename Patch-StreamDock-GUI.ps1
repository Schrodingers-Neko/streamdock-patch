<#
.SYNOPSIS
    Native Windows WinForms GUI wrapper for Patch-StreamDock.ps1.

.DESCRIPTION
    Provides a point-and-click interface for non-technical users to check, patch,
    and restore StreamDock.exe without using a terminal. Compatible with Windows
    PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Target = '',

    [Parameter()]
    [string[]]$Patches,

    [Parameter(DontShow = $true)]
    [switch]$SelfTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

function Find-StreamDockExe {
    $candidates = New-Object System.Collections.Generic.List[string]
    $candidates.Add('C:\Program Files (x86)\StreamDock\StreamDock.exe')
    $candidates.Add('C:\Program Files\StreamDock\StreamDock.exe')

    $regPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )

    foreach ($regPath in $regPaths) {
        $entries = Get-ItemProperty -Path $regPath -ErrorAction SilentlyContinue
        foreach ($entry in $entries) {
            $dispProp = $entry.PSObject.Properties['DisplayName']
            if ($null -eq $dispProp -or [string]::IsNullOrWhiteSpace([string]$dispProp.Value)) {
                continue
            }
            $dispName = [string]$dispProp.Value
            if ($dispName -like '*StreamDock*' -or $dispName -like '*Stream Dock*') {
                $locProp = $entry.PSObject.Properties['InstallLocation']
                if ($null -ne $locProp -and -not [string]::IsNullOrWhiteSpace([string]$locProp.Value)) {
                    $candidates.Add((Join-Path -Path ([string]$locProp.Value) -ChildPath 'StreamDock.exe'))
                }
                $iconProp = $entry.PSObject.Properties['DisplayIcon']
                if ($null -ne $iconProp -and -not [string]::IsNullOrWhiteSpace([string]$iconProp.Value)) {
                    $iconPath = ([string]$iconProp.Value).Split(',')[0].Trim('"')
                    if ($iconPath -like '*StreamDock.exe') {
                        $candidates.Add($iconPath)
                    }
                }
            }
        }
    }

    foreach ($cand in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($cand) -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
            return $cand
        }
    }

    return 'C:\Program Files (x86)\StreamDock\StreamDock.exe'
}

function Format-ProcessArg {
    param([string]$Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Invoke-PatcherCli {
    param(
        [string]$TargetPath,
        [string]$Mode,
        [string[]]$SelectedPatches,
        [bool]$PumpEvents = $false
    )

    $patchScript = Join-Path -Path $PSScriptRoot -ChildPath 'Patch-StreamDock.ps1'
    if (-not (Test-Path -LiteralPath $patchScript -PathType Leaf)) {
        return [PSCustomObject]@{
            ExitCode = 1
            StdOut   = ''
            StdErr   = "Missing helper script: $patchScript"
        }
    }

    $hostExe = (Get-Process -Id $PID).Path
    $argList = New-Object System.Collections.Generic.List[string]
    $argList.Add('-NoProfile')
    $argList.Add('-ExecutionPolicy')
    $argList.Add('Bypass')
    $argList.Add('-File')
    $argList.Add((Format-ProcessArg $patchScript))
    $argList.Add('-Target')
    $argList.Add((Format-ProcessArg $TargetPath))
    $argList.Add('-Mode')
    $argList.Add($Mode)
    $argList.Add('-Patches')
    $argList.Add((Format-ProcessArg ($SelectedPatches -join ',')))

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $hostExe
    $psi.Arguments = [string]::Join(' ', $argList)
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        while (-not $proc.HasExited) {
            if ($PumpEvents) {
                [System.Windows.Forms.Application]::DoEvents()
            }
            Start-Sleep -Milliseconds 50
        }
        $proc.WaitForExit()
        $stdout = $outTask.Result
        $stderr = $errTask.Result
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdout
            StdErr   = $stderr
        }
    } finally {
        $proc.Dispose()
    }
}

function Confirm-CloseRunningStreamDock {
    param([string]$TargetPath)

    if (-not (Test-Path -LiteralPath $TargetPath -PathType Leaf)) {
        return $true
    }

    $targetNorm = [System.IO.Path]::GetFullPath($TargetPath).ToLowerInvariant()
    $defaultNorm = [System.IO.Path]::GetFullPath('C:\Program Files (x86)\StreamDock\StreamDock.exe').ToLowerInvariant()

    $matchingPids = New-Object System.Collections.Generic.List[int]
    $procs = Get-CimInstance -ClassName Win32_Process -Filter "Name='StreamDock.exe'" -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        $exePath = $p.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($exePath)) {
            if ($targetNorm -eq $defaultNorm) {
                $matchingPids.Add([int]$p.ProcessId)
            }
            continue
        }
        $procNorm = [System.IO.Path]::GetFullPath($exePath).ToLowerInvariant()
        if ($procNorm -eq $targetNorm) {
            $matchingPids.Add([int]$p.ProcessId)
        }
    }

    if ($matchingPids.Count -eq 0) {
        return $true
    }

    $answer = [System.Windows.Forms.MessageBox]::Show(
        'Stream Dock is currently running. Close it now and continue?',
        'Stream Dock Running',
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question
    )
    if ($answer -ne [System.Windows.Forms.DialogResult]::Yes) {
        return $false
    }

    try {
        foreach ($procId in $matchingPids) {
            Stop-Process -Id $procId -Force -ErrorAction Stop
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(3)
        while ([DateTime]::UtcNow -lt $deadline) {
            $stillAlive = $false
            foreach ($procId in $matchingPids) {
                if ($null -ne (Get-Process -Id $procId -ErrorAction SilentlyContinue)) {
                    $stillAlive = $true
                    break
                }
            }
            if (-not $stillAlive) {
                return $true
            }
            Start-Sleep -Milliseconds 150
        }
    } catch {
        [System.Windows.Forms.MessageBox]::Show(
            "Could not close Stream Dock automatically.`r`nPlease right-click the Stream Dock tray icon -> Exit, then try again.",
            'Unable to Close Stream Dock',
            [System.Windows.Forms.MessageBoxButtons]::OK,
            [System.Windows.Forms.MessageBoxIcon]::Warning
        ) | Out-Null
        return $false
    }

    [System.Windows.Forms.MessageBox]::Show(
        "Stream Dock did not exit in time.`r`nPlease right-click the Stream Dock tray icon -> Exit, then try again.",
        'Stream Dock Still Running',
        [System.Windows.Forms.MessageBoxButtons]::OK,
        [System.Windows.Forms.MessageBoxIcon]::Warning
    ) | Out-Null
    return $false
}

$initialTarget = if (-not [string]::IsNullOrWhiteSpace($Target)) { $Target } else { Find-StreamDockExe }

$initialPatchSet = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
if ($null -ne $Patches -and $Patches.Count -gt 0) {
    foreach ($item in $Patches) {
        if ($null -eq $item) { continue }
        foreach ($part in $item.Split(',')) {
            $tok = $part.Trim().ToLowerInvariant()
            if ($tok -eq 'all') {
                [void]$initialPatchSet.Add('region_gate')
                [void]$initialPatchSet.Add('k1pro_dropdown')
                [void]$initialPatchSet.Add('background_focus')
            } elseif (-not [string]::IsNullOrEmpty($tok)) {
                [void]$initialPatchSet.Add($tok)
            }
        }
    }
} else {
    [void]$initialPatchSet.Add('region_gate')
}

$form = New-Object System.Windows.Forms.Form
$form.Text = 'Stream Dock Patcher'
$form.ClientSize = New-Object System.Drawing.Size(640, 476)
$form.FormBorderStyle = [System.Windows.Forms.FormBorderStyle]::FixedDialog
$form.MaximizeBox = $false
$form.StartPosition = [System.Windows.Forms.FormStartPosition]::CenterScreen
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

$lblTarget = New-Object System.Windows.Forms.Label
$lblTarget.Text = 'StreamDock.exe:'
$lblTarget.Location = New-Object System.Drawing.Point(16, 18)
$lblTarget.Size = New-Object System.Drawing.Size(105, 22)
$form.Controls.Add($lblTarget)

$txtTarget = New-Object System.Windows.Forms.TextBox
$txtTarget.Text = $initialTarget
$txtTarget.Location = New-Object System.Drawing.Point(126, 15)
$txtTarget.Size = New-Object System.Drawing.Size(404, 24)
$form.Controls.Add($txtTarget)

$btnBrowse = New-Object System.Windows.Forms.Button
$btnBrowse.Text = 'Browse...'
$btnBrowse.Location = New-Object System.Drawing.Point(538, 14)
$btnBrowse.Size = New-Object System.Drawing.Size(86, 26)
$form.Controls.Add($btnBrowse)

$lblStatus = New-Object System.Windows.Forms.Label
$lblStatus.Text = 'Status: Checking...'
$lblStatus.Location = New-Object System.Drawing.Point(16, 52)
$lblStatus.Size = New-Object System.Drawing.Size(608, 24)
$lblStatus.Font = New-Object System.Drawing.Font('Segoe UI', 9.5, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($lblStatus)

$chkRegionGate = New-Object System.Windows.Forms.CheckBox
$chkRegionGate.Text = 'Unlock language region lock (use English with mainland China models)'
$chkRegionGate.Location = New-Object System.Drawing.Point(16, 82)
$chkRegionGate.Size = New-Object System.Drawing.Size(608, 24)
$chkRegionGate.Checked = $initialPatchSet.Contains('region_gate')
$form.Controls.Add($chkRegionGate)

$chkBackgroundFocus = New-Object System.Windows.Forms.CheckBox
$chkBackgroundFocus.Text = 'Fix --RunInBackground focus-stealing handover (prevent window popup)'
$chkBackgroundFocus.Location = New-Object System.Drawing.Point(16, 108)
$chkBackgroundFocus.Size = New-Object System.Drawing.Size(608, 24)
$chkBackgroundFocus.Checked = $initialPatchSet.Contains('background_focus')
$form.Controls.Add($chkBackgroundFocus)

$chkK1Pro = New-Object System.Windows.Forms.CheckBox
$chkK1Pro.Text = 'Unlock K1Pro language dropdown (only needed for K1Pro models)'
$chkK1Pro.Location = New-Object System.Drawing.Point(16, 134)
$chkK1Pro.Size = New-Object System.Drawing.Size(608, 24)
$chkK1Pro.Checked = $initialPatchSet.Contains('k1pro_dropdown')
$form.Controls.Add($chkK1Pro)

$btnPatch = New-Object System.Windows.Forms.Button
$btnPatch.Text = 'Apply Selected'
$btnPatch.Location = New-Object System.Drawing.Point(16, 168)
$btnPatch.Size = New-Object System.Drawing.Size(175, 32)
$btnPatch.Enabled = $false
$form.Controls.Add($btnPatch)

$btnRestore = New-Object System.Windows.Forms.Button
$btnRestore.Text = 'Revert Selected'
$btnRestore.Location = New-Object System.Drawing.Point(201, 168)
$btnRestore.Size = New-Object System.Drawing.Size(175, 32)
$btnRestore.Enabled = $false
$form.Controls.Add($btnRestore)

$btnRefresh = New-Object System.Windows.Forms.Button
$btnRefresh.Text = 'Refresh Status'
$btnRefresh.Location = New-Object System.Drawing.Point(386, 168)
$btnRefresh.Size = New-Object System.Drawing.Size(130, 32)
$form.Controls.Add($btnRefresh)

$txtLog = New-Object System.Windows.Forms.TextBox
$txtLog.Location = New-Object System.Drawing.Point(16, 212)
$txtLog.Size = New-Object System.Drawing.Size(608, 224)
$txtLog.Multiline = $true
$txtLog.ReadOnly = $true
$txtLog.ScrollBars = [System.Windows.Forms.ScrollBars]::Vertical
$txtLog.Font = New-Object System.Drawing.Font('Consolas', 9)
$txtLog.BackColor = [System.Drawing.SystemColors]::Window
$form.Controls.Add($txtLog)

$lblFooter = New-Object System.Windows.Forms.Label
$lblFooter.Text = 'Select any combination of patches above. Re-run after Stream Dock updates.'
$lblFooter.Location = New-Object System.Drawing.Point(16, 445)
$lblFooter.Size = New-Object System.Drawing.Size(608, 22)
$lblFooter.ForeColor = [System.Drawing.Color]::DimGray
$form.Controls.Add($lblFooter)

$script:IsBusy = $false

$getSelectedPatches = {
    $selected = New-Object System.Collections.Generic.List[string]
    if ($chkRegionGate.Checked) { $selected.Add('region_gate') }
    if ($chkK1Pro.Checked) { $selected.Add('k1pro_dropdown') }
    if ($chkBackgroundFocus.Checked) { $selected.Add('background_focus') }
    return ,$selected.ToArray()
}

$setBusy = {
    param([bool]$Busy)
    $script:IsBusy = $Busy
    if ($Busy) {
        $form.UseWaitCursor = $true
        $btnPatch.Enabled = $false
        $btnRestore.Enabled = $false
        $btnRefresh.Enabled = $false
        $btnBrowse.Enabled = $false
        $chkRegionGate.Enabled = $false
        $chkBackgroundFocus.Enabled = $false
        $chkK1Pro.Enabled = $false
        $txtTarget.Enabled = $false
    } else {
        $form.UseWaitCursor = $false
        $btnRefresh.Enabled = $true
        $btnBrowse.Enabled = $true
        $chkRegionGate.Enabled = $true
        $chkBackgroundFocus.Enabled = $true
        $chkK1Pro.Enabled = $true
        $txtTarget.Enabled = $true
    }
    [System.Windows.Forms.Application]::DoEvents()
}

$refreshStatus = {
    $path = $txtTarget.Text.Trim()
    if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $lblStatus.Text = 'Status: StreamDock.exe not found (click Browse...)'
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkRed
        $btnPatch.Enabled = $false
        $btnRestore.Enabled = $false
        $txtLog.Text = "File not found: $path"
        return
    }

    $selected = & $getSelectedPatches
    if ($selected.Length -eq 0) {
        $lblStatus.Text = 'Status: Select at least one patch'
        $lblStatus.ForeColor = [System.Drawing.Color]::DimGray
        $btnPatch.Enabled = $false
        $btnRestore.Enabled = $false
        $txtLog.Text = 'Check one or more patches above to inspect, apply, or revert.'
        return
    }

    $res = Invoke-PatcherCli -TargetPath $path -Mode 'Check' -SelectedPatches $selected -PumpEvents (-not [bool]$SelfTest)
    $combined = ($res.StdOut + "`n" + $res.StdErr).Trim()
    $txtLog.Text = ($combined -replace "`r?`n", "`r`n")

    if ($res.ExitCode -ne 0) {
        $lblStatus.Text = 'Status: Unsupported or unrecognized build'
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkRed
        $btnPatch.Enabled = $false
        $btnRestore.Enabled = $false
        return
    }

    $unpatchedMatches = [regex]::Matches($res.StdOut, 'state=unpatched\b')
    $patchedMatches = [regex]::Matches($res.StdOut, 'state=patched\b')
    $unpatchedCount = $unpatchedMatches.Count
    $patchedCount = $patchedMatches.Count

    if ($unpatchedCount -gt 0 -and $patchedCount -eq 0) {
        $lblStatus.Text = 'Status: Unpatched (Ready to apply selected)'
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkBlue
        $btnPatch.Enabled = $true
        $btnRestore.Enabled = $false
    } elseif ($patchedCount -gt 0 -and $unpatchedCount -eq 0) {
        $lblStatus.Text = 'Status: Patched (All selected active)'
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkGreen
        $btnPatch.Enabled = $false
        $btnRestore.Enabled = $true
    } elseif ($patchedCount -gt 0 -and $unpatchedCount -gt 0) {
        $lblStatus.Text = 'Status: Partially Patched'
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkOrange
        $btnPatch.Enabled = $true
        $btnRestore.Enabled = $true
    } else {
        $lblStatus.Text = 'Status: Unsupported or unrecognized build'
        $lblStatus.ForeColor = [System.Drawing.Color]::DarkRed
        $btnPatch.Enabled = $false
        $btnRestore.Enabled = $false
    }
}

$runAction = {
    param([string]$ActionMode, [string]$SuccessTitle)

    $selected = & $getSelectedPatches
    if ($selected.Length -eq 0) {
        return
    }

    $path = $txtTarget.Text.Trim()
    if (-not (Confirm-CloseRunningStreamDock -TargetPath $path)) {
        return
    }

    & $setBusy $true
    $savedLog = ''
    try {
        if ($ActionMode -eq 'Apply') {
            $lblStatus.Text = 'Status: Applying patch (approve UAC prompt if shown)...'
        } else {
            $lblStatus.Text = 'Status: Reverting patch (approve UAC prompt if shown)...'
        }
        $lblStatus.ForeColor = [System.Drawing.SystemColors]::ControlText
        [System.Windows.Forms.Application]::DoEvents()

        $res = Invoke-PatcherCli -TargetPath $path -Mode $ActionMode -SelectedPatches $selected -PumpEvents (-not [bool]$SelfTest)
        $combined = ($res.StdOut + "`n" + $res.StdErr).Trim()
        & $refreshStatus
        if (-not [string]::IsNullOrEmpty($combined)) {
            $savedLog = ($combined -replace "`r?`n", "`r`n")
            $txtLog.Text = $savedLog
        }

        if ($res.ExitCode -eq 0) {
            $detailMsg = if ($ActionMode -eq 'Apply' -and ($selected -contains 'region_gate' -or $selected -contains 'k1pro_dropdown')) {
                "$SuccessTitle`r`n`r`nYou can now open Stream Dock (and select English in Settings -> Language if needed)."
            } else {
                "$SuccessTitle`r`n`r`nYou can now reopen Stream Dock."
            }
            [System.Windows.Forms.MessageBox]::Show(
                $detailMsg,
                'Success',
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Information
            ) | Out-Null
        } else {
            $errDetail = if (-not [string]::IsNullOrWhiteSpace($res.StdErr)) { $res.StdErr.Trim() } else { $combined }
            [System.Windows.Forms.MessageBox]::Show(
                "Operation failed:`r`n`r`n$errDetail",
                'Patcher Error',
                [System.Windows.Forms.MessageBoxButtons]::OK,
                [System.Windows.Forms.MessageBoxIcon]::Error
            ) | Out-Null
        }
    } finally {
        & $setBusy $false
        & $refreshStatus
        if (-not [string]::IsNullOrEmpty($savedLog)) {
            $txtLog.Text = $savedLog
        }
    }
}

$btnBrowse.Add_Click({
    $dlg = New-Object System.Windows.Forms.OpenFileDialog
    $dlg.Title = 'Select StreamDock.exe'
    $dlg.Filter = 'StreamDock.exe|StreamDock.exe|Executable Files (*.exe)|*.exe'
    $curDir = Split-Path -Path $txtTarget.Text.Trim() -Parent -ErrorAction SilentlyContinue
    if (-not [string]::IsNullOrWhiteSpace($curDir) -and (Test-Path -LiteralPath $curDir -PathType Container)) {
        $dlg.InitialDirectory = $curDir
    }
    try {
        if ($dlg.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
            $txtTarget.Text = $dlg.FileName
            & $refreshStatus
        }
    } finally {
        $dlg.Dispose()
    }
})

$chkRegionGate.Add_CheckedChanged({
    & $refreshStatus
})

$chkBackgroundFocus.Add_CheckedChanged({
    & $refreshStatus
})

$chkK1Pro.Add_CheckedChanged({
    & $refreshStatus
})

$btnRefresh.Add_Click({
    & $refreshStatus
})

$btnPatch.Add_Click({
    & $runAction 'Apply' 'Selected Stream Dock patch(es) have been applied!'
})

$btnRestore.Add_Click({
    & $runAction 'Revert' 'Selected Stream Dock patch(es) have been reverted!'
})

if ($SelfTest) {
    & $refreshStatus
    $sel = & $getSelectedPatches
    Write-Output ("GUI_TARGET={0}" -f $txtTarget.Text)
    Write-Output ("GUI_PATCHES={0}" -f ($sel -join ','))
    Write-Output ("GUI_STATUS={0}" -f $lblStatus.Text)
    Write-Output ("GUI_PATCH_ENABLED={0}" -f $btnPatch.Enabled)
    Write-Output ("GUI_RESTORE_ENABLED={0}" -f $btnRestore.Enabled)
    $form.Dispose()
    exit 0
}

$form.Add_FormClosing({
    param($sender, $e)
    if ($script:IsBusy) {
        $e.Cancel = $true
    }
})

$form.Add_Shown({
    & $refreshStatus
})

try {
    [void]$form.ShowDialog()
} finally {
    $form.Dispose()
}
