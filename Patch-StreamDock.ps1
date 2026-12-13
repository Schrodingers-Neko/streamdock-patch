<#
.SYNOPSIS
    Idempotent, anchor-verified binary patcher for StreamDock.exe.

.DESCRIPTION
    Parses the PE32+ (x64) headers of StreamDock.exe, locates patch sites via
    masked byte patterns, control-flow verification, and .rdata string-xref anchors,
    and safely checks, applies, or reverts selected patches:
      - region_gate: bypass mainland China language lock (Hotspot/AJAZZ)
      - k1pro_dropdown: bypass K1Pro Chinese-only language dropdown override
      - background_focus: fix --RunInBackground focus-stealing IPC handover
#>
[CmdletBinding()]
param(
    [Parameter()]
    [string]$Target = 'C:\Program Files (x86)\StreamDock\StreamDock.exe',

    [Parameter()]
    [ValidateSet('Check', 'Apply', 'Revert')]
    [string]$Mode = 'Check',

    [Parameter()]
    [string[]]$Patches,

    [Parameter()]
    [switch]$All,

    [Parameter()]
    [switch]$IncludeK1Pro,

    [Parameter()]
    [switch]$IncludeBackgroundFocus,

    [Parameter()]
    [switch]$FromBackup,

    [Parameter()]
    [switch]$NoBackup,

    [Parameter()]
    [switch]$NoElevate,

    [Parameter(DontShow = $true)]
    [switch]$ElevatedChild,

    [Parameter(DontShow = $true)]
    [string]$OutputLog
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:DefaultTarget = 'C:\Program Files (x86)\StreamDock\StreamDock.exe'
$Script:AllPatchIds = @('region_gate', 'k1pro_dropdown', 'background_focus')

function Throw-PatchError {
    param([string]$Message)
    throw [System.InvalidOperationException]::new($Message)
}

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-LogLine {
    param([string]$Message)
    if (-not [string]::IsNullOrEmpty($Script:ActiveOutputLog)) {
        [System.IO.File]::AppendAllText($Script:ActiveOutputLog, $Message + [Environment]::NewLine, [System.Text.Encoding]::UTF8)
    }
    Write-Output $Message
}

function Format-CliArg {
    param([string]$Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Parse-Pe32Plus {
    param([byte[]]$Data)

    if ($Data.Length -lt 0x40 -or $Data[0] -ne 0x4D -or $Data[1] -ne 0x5A) {
        Throw-PatchError 'Target is not a valid MZ executable.'
    }

    $eLfanew = [BitConverter]::ToUInt32($Data, 0x3C)
    if ($eLfanew + 24 -gt $Data.Length -or
        $Data[$eLfanew] -ne 0x50 -or $Data[$eLfanew + 1] -ne 0x45 -or
        $Data[$eLfanew + 2] -ne 0x00 -or $Data[$eLfanew + 3] -ne 0x00) {
        Throw-PatchError 'Target does not contain a valid PE signature.'
    }

    $numSections = [BitConverter]::ToUInt16($Data, $eLfanew + 6)
    $optHeaderSize = [BitConverter]::ToUInt16($Data, $eLfanew + 20)
    $optOff = [int]$eLfanew + 24

    if ($optOff + $optHeaderSize -gt $Data.Length -or $optHeaderSize -lt 32) {
        Throw-PatchError 'PE optional header is truncated or malformed.'
    }

    $magic = [BitConverter]::ToUInt16($Data, $optOff)
    if ($magic -ne 0x20B) {
        Throw-PatchError ("Expected PE32+ (0x20b) executable, got magic 0x{0:x}." -f $magic)
    }

    $imageBase = [BitConverter]::ToUInt64($Data, $optOff + 24)
    $secOff = $optOff + [int]$optHeaderSize
    if ($secOff + ([int]$numSections * 40) -gt $Data.Length) {
        Throw-PatchError 'PE section table exceeds file bounds.'
    }

    $sections = @{}
    for ($i = 0; $i -lt $numSections; $i++) {
        $entry = $secOff + ($i * 40)
        $rawName = $Data[$entry..($entry + 7)]
        $zeroIdx = [Array]::IndexOf($rawName, [byte]0)
        $nameLen = if ($zeroIdx -ge 0) { $zeroIdx } else { 8 }
        $name = [System.Text.Encoding]::ASCII.GetString($rawName, 0, $nameLen)

        $vsize = [BitConverter]::ToUInt32($Data, $entry + 8)
        $vaddr = [BitConverter]::ToUInt32($Data, $entry + 12)
        $rsize = [BitConverter]::ToUInt32($Data, $entry + 16)
        $rptr = [BitConverter]::ToUInt32($Data, $entry + 20)

        if (([int64]$rptr + [int64]$rsize) -gt $Data.Length) {
            Throw-PatchError "PE section '$name' raw data extends past EOF."
        }

        $sections[$name] = [PSCustomObject]@{
            Name           = $name
            VirtualSize    = [uint64]$vsize
            VirtualAddress = [uint64]$vaddr
            RawSize        = [int]$rsize
            RawPointer     = [int]$rptr
        }
    }

    if (-not $sections.ContainsKey('.text')) {
        Throw-PatchError "Required PE section '.text' not found."
    }
    if (-not $sections.ContainsKey('.rdata')) {
        Throw-PatchError "Required PE section '.rdata' not found."
    }

    return [PSCustomObject]@{
        ImageBase = [uint64]$imageBase
        Sections  = $sections
    }
}

function Read-CStrAtVa {
    param(
        [byte[]]$Data,
        [PSCustomObject]$Pe,
        [uint64]$Va,
        [int]$MaxLen = 256
    )

    if ($Va -lt $Pe.ImageBase) {
        return $null
    }

    $rdata = $Pe.Sections['.rdata']
    $rva = $Va - $Pe.ImageBase
    $span = if ($rdata.VirtualSize -gt 0) {
        [Math]::Min($rdata.VirtualSize, [uint64]$rdata.RawSize)
    } else {
        [uint64]$rdata.RawSize
    }

    if ($rva -lt $rdata.VirtualAddress -or $rva -ge ($rdata.VirtualAddress + $span)) {
        return $null
    }

    $rawStart = $rdata.RawPointer + [int]($rva - $rdata.VirtualAddress)
    $rawLimit = [Math]::Min($rdata.RawPointer + $rdata.RawSize, $rawStart + $MaxLen)
    $searchCount = $rawLimit - $rawStart
    if ($searchCount -le 0) {
        return $null
    }

    $zeroPos = [Array]::IndexOf($Data, [byte]0, $rawStart, $searchCount)
    if ($zeroPos -lt 0) {
        return $null
    }

    try {
        return [System.Text.Encoding]::UTF8.GetString($Data, $rawStart, $zeroPos - $rawStart)
    } catch {
        return $null
    }
}

function Find-RipLeaTargets {
    param(
        [byte[]]$Data,
        [PSCustomObject]$Pe,
        [PSCustomObject]$TextSec,
        [int]$StartOff,
        [int]$EndOff
    )

    $results = New-Object System.Collections.Generic.List[object]
    $textBaseVa = $Pe.ImageBase + $TextSec.VirtualAddress
    $textRaw = $TextSec.RawPointer
    $lo = [Math]::Max(0, $StartOff)
    $hi = [Math]::Min($TextSec.RawSize - 7, $EndOff - 7)

    for ($pos = $lo; $pos -le $hi; $pos++) {
        $b0 = $Data[$textRaw + $pos]
        if (($b0 -eq 0x48 -or $b0 -eq 0x4C) -and $Data[$textRaw + $pos + 1] -eq 0x8D) {
            $b2 = $Data[$textRaw + $pos + 2]
            if (($b2 -band 0xC7) -eq 0x05) {
                $disp = [BitConverter]::ToInt32($Data, $textRaw + $pos + 3)
                $instrVa = $textBaseVa + [uint64]$pos
                $signedTarget = [int64]$instrVa + 7 + [int64]$disp
                if ($signedTarget -gt 0) {
                    $targetVa = [uint64]$signedTarget
                    $strVal = Read-CStrAtVa -Data $Data -Pe $Pe -Va $targetVa
                    if ($null -ne $strVal) {
                        $results.Add([PSCustomObject]@{
                            InstrVa  = $instrVa
                            TargetVa = $targetVa
                            Text     = $strVal
                        })
                    }
                }
            }
        }
    }

    return $results
}

function Find-MaskedPatternMatches {
    param(
        [byte[]]$Data,
        [int]$RegionStart,
        [int]$RegionLength,
        [int[]]$Pattern,
        [int]$PivotIndex
    )

    $matches = New-Object System.Collections.Generic.List[int]
    $patLen = $Pattern.Length
    if ($RegionLength -lt $patLen) {
        return $matches
    }

    $pivotByte = [byte]$Pattern[$PivotIndex]
    $searchStart = $RegionStart + $PivotIndex
    $searchEnd = $RegionStart + $RegionLength - $patLen + $PivotIndex

    $cursor = $searchStart
    while ($cursor -le $searchEnd) {
        $count = $searchEnd - $cursor + 1
        $hit = [Array]::IndexOf($Data, $pivotByte, $cursor, $count)
        if ($hit -lt 0) {
            break
        }

        $candStart = $hit - $PivotIndex
        $matched = $true
        for ($j = 0; $j -lt $patLen; $j++) {
            $expected = $Pattern[$j]
            if ($expected -ge 0 -and $Data[$candStart + $j] -ne [byte]$expected) {
                $matched = $false
                break
            }
        }

        if ($matched) {
            $matches.Add($candStart - $RegionStart)
        }

        $cursor = $hit + 1
    }

    return $matches
}

function Verify-PatchAnchors {
    param(
        [byte[]]$Data,
        [PSCustomObject]$Pe,
        [PSCustomObject]$TextSec,
        [PSCustomObject]$Spec,
        [int]$MatchStart
    )

    $textBaseVa = $Pe.ImageBase + $TextSec.VirtualAddress
    $textRaw = $TextSec.RawPointer

    if ($Spec.AnchorKind -eq 'region_gate') {
        $backLeas = Find-RipLeaTargets -Data $Data -Pe $Pe -TextSec $TextSec `
            -StartOff ($MatchStart - 32) -EndOff $MatchStart
        $ajazzHit = $backLeas | Where-Object { $_.Text -ceq 'AJAZZ' } | Select-Object -First 1
        if ($null -eq $ajazzHit) {
            return $null
        }

        $fwdLeas = Find-RipLeaTargets -Data $Data -Pe $Pe -TextSec $TextSec `
            -StartOff $MatchStart -EndOff ($MatchStart + 0x280)
        $promptHit = $fwdLeas | Where-Object { $_.Text.StartsWith('This device is %1 version', [System.StringComparison]::Ordinal) } | Select-Object -First 1
        if ($null -eq $promptHit) {
            return $null
        }

        return ("anchors verified: 'AJAZZ' @ 0x{0:x}, 'This device is %1 version...' @ 0x{1:x}" -f $ajazzHit.InstrVa, $promptHit.InstrVa)
    }

    if ($Spec.AnchorKind -eq 'k1pro_dropdown') {
        if ($Data[$textRaw + $MatchStart] -ne 0x48 -or
            $Data[$textRaw + $MatchStart + 1] -ne 0x8D -or
            $Data[$textRaw + $MatchStart + 2] -ne 0x0D) {
            return $null
        }

        $disp = [BitConverter]::ToInt32($Data, $textRaw + $MatchStart + 3)
        $matchVa = $textBaseVa + [uint64]$MatchStart
        $signedTarget = [int64]$matchVa + 7 + [int64]$disp
        if ($signedTarget -le 0) {
            return $null
        }
        $k1proStr = Read-CStrAtVa -Data $Data -Pe $Pe -Va ([uint64]$signedTarget)
        if ($k1proStr -cne 'K1Pro') {
            return $null
        }

        $fwdLeas = Find-RipLeaTargets -Data $Data -Pe $Pe -TextSec $TextSec `
            -StartOff $MatchStart -EndOff ($MatchStart + 0x80)
        $zhUtf8 = [System.Text.Encoding]::UTF8.GetString([byte[]]@(0xE4, 0xB8, 0xAD, 0xE6, 0x96, 0x87))
        $zhHit = $fwdLeas | Where-Object { $_.Text -ceq $zhUtf8 } | Select-Object -First 1
        if ($null -eq $zhHit) {
            return $null
        }

        return ("anchors verified: 'K1Pro' @ 0x{0:x}, 'Chinese' @ 0x{1:x}" -f $matchVa, $zhHit.InstrVa)
    }

    Throw-PatchError "Unknown anchor kind: $($Spec.AnchorKind)"
}

function Test-BytesEqual {
    param(
        [byte[]]$Data,
        [int]$Offset,
        [byte[]]$Expected
    )

    if ($Offset -lt 0 -or ($Offset + $Expected.Length) -gt $Data.Length) {
        return $false
    }
    for ($i = 0; $i -lt $Expected.Length; $i++) {
        if ($Data[$Offset + $i] -ne $Expected[$i]) {
            return $false
        }
    }
    return $true
}

function Inspect-BackgroundFocusCandidate {
    param(
        [byte[]]$Data,
        [PSCustomObject]$Pe,
        [PSCustomObject]$TextSec,
        [PSCustomObject]$Spec,
        [int]$MatchStart
    )

    $textRaw = $TextSec.RawPointer
    $textSize = $TextSec.RawSize
    $textBaseVa = $Pe.ImageBase + $TextSec.VirtualAddress
    $textEndVa = $textBaseVa + [uint64]$textSize
    $matchVa = $textBaseVa + [uint64]$MatchStart

    # 1. Primary string anchor: lea rdx, [rip + disp] must resolve to "--RunInBackground"
    $dispStr = [BitConverter]::ToInt32($Data, $textRaw + $MatchStart + 3)
    $strTargetSigned = [int64]$matchVa + 7 + [int64]$dispStr
    if ($strTargetSigned -le 0) {
        return $null
    }
    $strVal = Read-CStrAtVa -Data $Data -Pe $Pe -Va ([uint64]$strTargetSigned)
    if ($strVal -cne '--RunInBackground') {
        return $null
    }

    $slotArg1 = $Data[$textRaw + $MatchStart + 11]

    # 2. Surrounding function string anchors: "--------- requestType  ", ";", and "://"
    $backLeas = Find-RipLeaTargets -Data $Data -Pe $Pe -TextSec $TextSec `
        -StartOff ($MatchStart - 0x100) -EndOff $MatchStart
    $reqHit = $backLeas | Where-Object { $_.Text -ceq '--------- requestType  ' } | Select-Object -First 1
    $semiHit = $backLeas | Where-Object { $_.Text -ceq ';' } | Select-Object -First 1
    if ($null -eq $reqHit -or $null -eq $semiHit) {
        return $null
    }

    $fwdLeas = Find-RipLeaTargets -Data $Data -Pe $Pe -TextSec $TextSec `
        -StartOff ($MatchStart + 26) -EndOff ($MatchStart + 0x40)
    $schemeHit = $fwdLeas | Where-Object { $_.Text -ceq '://' } | Select-Object -First 1
    if ($null -eq $schemeHit) {
        return $null
    }

    # 3. Locate the preceding `args.size() <= 1` -> `jle show_va` check
    $jleWinStart = [Math]::Max(0, $MatchStart - 0x60)
    $jleWinLen = $MatchStart - $jleWinStart
    $jlePat = [int[]]@(
        0x48, 0x8D, 0x4C, 0x24, -1,
        0xFF, 0x15, -1, -1, -1, -1,
        0x83, 0xF8, 0x01,
        0x0F, 0x8E, -1, -1, -1, -1
    )
    $jleHits = @(Find-MaskedPatternMatches -Data $Data -RegionStart ($textRaw + $jleWinStart) `
        -RegionLength $jleWinLen -Pattern $jlePat -PivotIndex 15)
    if ($jleHits.Count -ne 1) {
        return $null
    }

    $jleOff = $jleWinStart + $jleHits[0]
    $slotArgs = $Data[$textRaw + $jleOff + 4]
    $jleRel32 = [BitConverter]::ToInt32($Data, $textRaw + $jleOff + 16)
    $jleNextVa = $textBaseVa + [uint64]($jleOff + 20)
    $showSigned = [int64]$jleNextVa + [int64]$jleRel32
    if ($showSigned -le 0) {
        return $null
    }
    $showVa = [uint64]$showSigned

    $jeNextVa = $matchVa + 26
    if ($showVa -le 11) {
        return $null
    }
    $fallthroughVa = $showVa - 11
    if ($fallthroughVa -le $jeNextVa -or ($showVa + 29) -gt $textEndVa) {
        return $null
    }

    # 4. Verify fallthrough (~QString(&arg1)) -> showStreamDock() -> ~QStringList(&args) -> ~QString(&msg)
    $ftOff = [int]($fallthroughVa - $textBaseVa)
    $ftRaw = $textRaw + $ftOff
    if (-not (Test-BytesEqual -Data $Data -Offset $ftRaw -Expected ([byte[]]@(0x48, 0x8D, 0x4C, 0x24, $slotArg1))) -or
        -not (Test-BytesEqual -Data $Data -Offset ($ftRaw + 5) -Expected ([byte[]]@(0xFF, 0x15))) -or
        -not (Test-BytesEqual -Data $Data -Offset ($ftRaw + 11) -Expected ([byte[]]@(0x49, 0x8B, 0xCF))) -or
        $Data[$ftRaw + 14] -ne 0xE8 -or
        $Data[$ftRaw + 19] -ne 0x90 -or
        -not (Test-BytesEqual -Data $Data -Offset ($ftRaw + 20) -Expected ([byte[]]@(0x48, 0x8D, 0x4C, 0x24, $slotArgs))) -or
        $Data[$ftRaw + 25] -ne 0xE8 -or
        $Data[$ftRaw + 30] -ne 0x90 -or
        -not (Test-BytesEqual -Data $Data -Offset ($ftRaw + 31) -Expected ([byte[]]@(0x49, 0x8B, 0xCD))) -or
        -not (Test-BytesEqual -Data $Data -Offset ($ftRaw + 34) -Expected ([byte[]]@(0xFF, 0x15)))) {
        return $null
    }

    $dtorRel1 = [BitConverter]::ToInt32($Data, $ftRaw + 7)
    $dtorRel2 = [BitConverter]::ToInt32($Data, $ftRaw + 36)
    $iatDtor1 = [int64]($fallthroughVa + 11) + [int64]$dtorRel1
    $iatDtor2 = [int64]($fallthroughVa + 40) + [int64]$dtorRel2
    if ($iatDtor1 -le 0 -or $iatDtor1 -ne $iatDtor2) {
        return $null
    }

    $showCallRel = [BitConverter]::ToInt32($Data, $ftRaw + 15)
    $showTargetSigned = [int64]($showVa + 8) + [int64]$showCallRel
    $msgDtorVa = $fallthroughVa + 31

    # 5. Locate the unique compiler-generated early-return cleanup block in [je_next_va, fallthrough_va)
    $jeNextOff = $MatchStart + 26
    $searchLen = $ftOff - $jeNextOff
    $erPat = [int[]]@(
        0x48, 0x8D, 0x4C, 0x24, [int]$slotArg1,
        0xFF, 0x15, -1, -1, -1, -1,
        0x90,
        0x48, 0x8B, 0x44, 0x24, [int]$slotArgs
    )
    $erHits = @(Find-MaskedPatternMatches -Data $Data -RegionStart ($textRaw + $jeNextOff) `
        -RegionLength $searchLen -Pattern $erPat -PivotIndex 13)

    $erCandidates = New-Object System.Collections.Generic.List[uint64]
    foreach ($relOff in $erHits) {
        $erOff = $jeNextOff + $relOff
        $erVa = $textBaseVa + [uint64]$erOff
        $dtorRel3 = [BitConverter]::ToInt32($Data, $textRaw + $erOff + 7)
        $iatDtor3 = [int64]($erVa + 11) + [int64]$dtorRel3
        if ($iatDtor3 -ne $iatDtor1) {
            continue
        }

        $jmpHi = [Math]::Min($ftOff - 6, $erOff + 0x90)
        $jmpHits = New-Object System.Collections.Generic.List[int]
        for ($pos = $erOff + 17; $pos -le $jmpHi; $pos++) {
            if ($Data[$textRaw + $pos] -eq 0x90 -and $Data[$textRaw + $pos + 1] -eq 0xE9) {
                $jmpRel = [BitConverter]::ToInt32($Data, $textRaw + $pos + 2)
                $jmpTarget = [int64]($textBaseVa + [uint64]($pos + 6)) + [int64]$jmpRel
                if ($jmpTarget -eq [int64]$msgDtorVa) {
                    $jmpHits.Add($pos)
                }
            }
        }
        if ($jmpHits.Count -ne 1) {
            continue
        }

        $callsShow = $false
        $callLimit = $jmpHits[0] - 5
        for ($pos = $erOff + 17; $pos -le $callLimit; $pos++) {
            if ($Data[$textRaw + $pos] -eq 0xE8) {
                $cRel = [BitConverter]::ToInt32($Data, $textRaw + $pos + 1)
                $cTarget = [int64]($textBaseVa + [uint64]($pos + 5)) + [int64]$cRel
                if ($cTarget -eq $showTargetSigned) {
                    $callsShow = $true
                    break
                }
            }
        }
        if ($callsShow) {
            continue
        }

        $erCandidates.Add($erVa)
    }

    if ($erCandidates.Count -ne 1) {
        return $null
    }

    $earlyReturnVa = $erCandidates[0]
    $unpatchedRel64 = [int64]$fallthroughVa - [int64]$jeNextVa
    $patchedRel64 = [int64]$earlyReturnVa - [int64]$jeNextVa
    if ($unpatchedRel64 -eq $patchedRel64 -or
        $unpatchedRel64 -lt [int32]::MinValue -or $unpatchedRel64 -gt [int32]::MaxValue -or
        $patchedRel64 -lt [int32]::MinValue -or $patchedRel64 -gt [int32]::MaxValue) {
        return $null
    }

    $actualRel32 = [BitConverter]::ToInt32($Data, $textRaw + $MatchStart + $Spec.PatchOffset)
    $actualTarget = [int64]$jeNextVa + [int64]$actualRel32
    if ($actualTarget -eq [int64]$fallthroughVa) {
        $state = 'unpatched'
    } elseif ($actualTarget -eq [int64]$earlyReturnVa) {
        $state = 'patched'
    } else {
        return $null
    }

    $patchTextOff = $MatchStart + $Spec.PatchOffset
    $fileOffset = $textRaw + $patchTextOff
    $va = $textBaseVa + [uint64]$patchTextOff
    $unpatchedBytes = [BitConverter]::GetBytes([int32]$unpatchedRel64)
    $patchedBytes = [BitConverter]::GetBytes([int32]$patchedRel64)
    $expectedSlice = if ($state -eq 'unpatched') { $unpatchedBytes } else { $patchedBytes }
    if (-not (Test-BytesEqual -Data $Data -Offset $fileOffset -Expected $expectedSlice)) {
        return $null
    }

    $details = ("anchors verified: '--RunInBackground' @ 0x{0:x}, '--------- requestType  ' @ 0x{1:x}, '://' @ 0x{2:x}, fallthrough=0x{3:x}, early_return=0x{4:x}" -f `
        $matchVa, $reqHit.InstrVa, $schemeHit.InstrVa, $fallthroughVa, $earlyReturnVa)

    return [PSCustomObject]@{
        Spec           = $Spec
        State          = $state
        Va             = $va
        FileOffset     = $fileOffset
        UnpatchedBytes = $unpatchedBytes
        PatchedBytes   = $patchedBytes
        AnchorDetails  = $details
    }
}

function Resolve-PatchIds {
    param(
        [string[]]$ExplicitPatches,
        [bool]$AllPatches,
        [bool]$WithK1Pro,
        [bool]$WithBackgroundFocus
    )

    $hasExplicit = ($null -ne $ExplicitPatches -and $ExplicitPatches.Count -gt 0)
    if (($hasExplicit -or $AllPatches) -and ($WithK1Pro -or $WithBackgroundFocus)) {
        Throw-PatchError '-Patches/-All cannot be combined with -IncludeK1Pro or -IncludeBackgroundFocus.'
    }
    if ($hasExplicit -and $AllPatches) {
        Throw-PatchError '-Patches and -All cannot be combined.'
    }

    $result = New-Object System.Collections.Generic.List[string]
    if ($AllPatches) {
        foreach ($patchId in $Script:AllPatchIds) {
            $result.Add($patchId)
        }
        return ,$result
    }

    if ($hasExplicit) {
        $tokens = New-Object System.Collections.Generic.List[string]
        foreach ($item in $ExplicitPatches) {
            if ($null -eq $item) { continue }
            foreach ($part in $item.Split(',')) {
                $tok = $part.Trim().ToLowerInvariant()
                if (-not [string]::IsNullOrEmpty($tok)) {
                    $tokens.Add($tok)
                }
            }
        }
        if ($tokens.Count -eq 0) {
            Throw-PatchError ("No patches specified. Valid IDs: {0}, all." -f ($Script:AllPatchIds -join ', '))
        }
        foreach ($tok in $tokens) {
            if ($tok -eq 'all') {
                foreach ($patchId in $Script:AllPatchIds) {
                    if (-not $result.Contains($patchId)) {
                        $result.Add($patchId)
                    }
                }
            } elseif ($Script:AllPatchIds -contains $tok) {
                if (-not $result.Contains($tok)) {
                    $result.Add($tok)
                }
            } else {
                Throw-PatchError ("Unknown patch ID '{0}'. Valid IDs: {1}, all." -f $tok, ($Script:AllPatchIds -join ', '))
            }
        }
        return ,$result
    }

    $result.Add('region_gate')
    if ($WithK1Pro) {
        $result.Add('k1pro_dropdown')
    }
    if ($WithBackgroundFocus) {
        $result.Add('background_focus')
    }
    return ,$result
}

function Get-PatchSpecById {
    param([string]$PatchId)

    if ($PatchId -eq 'region_gate') {
        return [PSCustomObject]@{
            PatchId          = 'region_gate'
            UnpatchedPattern = [int[]]@(
                0xFF, 0x15, -1, -1, -1, -1,
                0x85, 0xC0,
                0x74, 0x05,
                0x45, 0x32, 0xFF,
                0xEB, 0x03,
                0x41, 0xB7, 0x01,
                0xE8, -1, -1, -1, -1
            )
            PatchedPattern   = [int[]]@(
                0xFF, 0x15, -1, -1, -1, -1,
                0x85, 0xC0,
                0x74, 0x05,
                0x45, 0x32, 0xFF,
                0xEB, 0x03,
                0x41, 0xB7, 0x00,
                0xE8, -1, -1, -1, -1
            )
            PivotIndex       = 16
            PatchOffset      = 17
            UnpatchedByte    = [byte]0x01
            PatchedByte      = [byte]0x00
            AnchorKind       = 'region_gate'
        }
    }

    if ($PatchId -eq 'k1pro_dropdown') {
        return [PSCustomObject]@{
            PatchId          = 'k1pro_dropdown'
            UnpatchedPattern = [int[]]@(
                0x48, 0x8D, 0x0D, -1, -1, -1, -1,
                0xE8, -1, -1, -1, -1,
                0x0F, 0xB6, 0xD8,
                0x48, 0x8D, 0x8D, -1, -1, -1, -1,
                0xFF, 0x15, -1, -1, -1, -1,
                0x84, 0xDB,
                0x74, -1
            )
            PatchedPattern   = [int[]]@(
                0x48, 0x8D, 0x0D, -1, -1, -1, -1,
                0xE8, -1, -1, -1, -1,
                0x0F, 0xB6, 0xD8,
                0x48, 0x8D, 0x8D, -1, -1, -1, -1,
                0xFF, 0x15, -1, -1, -1, -1,
                0x84, 0xDB,
                0xEB, -1
            )
            PivotIndex       = 14
            PatchOffset      = 30
            UnpatchedByte    = [byte]0x74
            PatchedByte      = [byte]0xEB
            AnchorKind       = 'k1pro_dropdown'
        }
    }

    if ($PatchId -eq 'background_focus') {
        return [PSCustomObject]@{
            PatchId          = 'background_focus'
            UnpatchedPattern = [int[]]@(
                0x48, 0x8D, 0x15, -1, -1, -1, -1,
                0x48, 0x8D, 0x4C, 0x24, -1,
                0xFF, 0x15, -1, -1, -1, -1,
                0x84, 0xC0,
                0x0F, 0x84, -1, -1, -1, -1
            )
            PatchedPattern   = $null
            PivotIndex       = 18
            PatchOffset      = 22
            UnpatchedByte    = $null
            PatchedByte      = $null
            AnchorKind       = 'background_focus'
        }
    }

    Throw-PatchError "Unknown patch ID: $PatchId"
}

function Get-SelectedSpecs {
    param([System.Collections.Generic.List[string]]$PatchIds)

    $list = New-Object System.Collections.Generic.List[object]
    foreach ($patchId in $PatchIds) {
        $list.Add((Get-PatchSpecById -PatchId $patchId))
    }
    return ,$list
}

function Inspect-PatchSite {
    param(
        [byte[]]$Data,
        [PSCustomObject]$Pe,
        [PSCustomObject]$Spec
    )

    $textSec = $Pe.Sections['.text']
    $textBaseVa = $Pe.ImageBase + $textSec.VirtualAddress

    if ($Spec.AnchorKind -eq 'background_focus') {
        $verified = New-Object System.Collections.Generic.List[object]
        foreach ($mStart in (Find-MaskedPatternMatches -Data $Data -RegionStart $textSec.RawPointer -RegionLength $textSec.RawSize -Pattern $Spec.UnpatchedPattern -PivotIndex $Spec.PivotIndex)) {
            $st = Inspect-BackgroundFocusCandidate -Data $Data -Pe $Pe -TextSec $textSec -Spec $Spec -MatchStart $mStart
            if ($null -ne $st) {
                $verified.Add($st)
            }
        }
        if ($verified.Count -eq 0) {
            Throw-PatchError "[$($Spec.PatchId)] No anchor-verified match found. This StreamDock.exe build may be unsupported."
        }
        if ($verified.Count -gt 1) {
            Throw-PatchError "[$($Spec.PatchId)] Ambiguous matches ($($verified.Count) verified sites); aborting fail-closed."
        }
        return $verified[0]
    }

    $unpatchedHits = New-Object System.Collections.Generic.List[object]
    $patchedHits = New-Object System.Collections.Generic.List[object]

    foreach ($mStart in (Find-MaskedPatternMatches -Data $Data -RegionStart $textSec.RawPointer -RegionLength $textSec.RawSize -Pattern $Spec.UnpatchedPattern -PivotIndex $Spec.PivotIndex)) {
        $details = Verify-PatchAnchors -Data $Data -Pe $Pe -TextSec $textSec -Spec $Spec -MatchStart $mStart
        if ($null -ne $details) {
            $unpatchedHits.Add([PSCustomObject]@{ Start = $mStart; Details = $details })
        }
    }

    foreach ($mStart in (Find-MaskedPatternMatches -Data $Data -RegionStart $textSec.RawPointer -RegionLength $textSec.RawSize -Pattern $Spec.PatchedPattern -PivotIndex $Spec.PivotIndex)) {
        $details = Verify-PatchAnchors -Data $Data -Pe $Pe -TextSec $textSec -Spec $Spec -MatchStart $mStart
        if ($null -ne $details) {
            $patchedHits.Add([PSCustomObject]@{ Start = $mStart; Details = $details })
        }
    }

    $total = $unpatchedHits.Count + $patchedHits.Count
    if ($total -eq 0) {
        Throw-PatchError "[$($Spec.PatchId)] No anchor-verified match found. This StreamDock.exe build may be unsupported."
    }
    if ($total -gt 1) {
        Throw-PatchError "[$($Spec.PatchId)] Ambiguous matches ($total verified sites); aborting fail-closed."
    }

    if ($unpatchedHits.Count -eq 1) {
        $hit = $unpatchedHits[0]
        $state = 'unpatched'
        $expectedByte = $Spec.UnpatchedByte
    } else {
        $hit = $patchedHits[0]
        $state = 'patched'
        $expectedByte = $Spec.PatchedByte
    }

    $patchTextOff = $hit.Start + $Spec.PatchOffset
    $fileOffset = $textSec.RawPointer + $patchTextOff
    $va = $textBaseVa + [uint64]$patchTextOff
    $actualByte = $Data[$fileOffset]
    if ($actualByte -ne $expectedByte) {
        Throw-PatchError ("[$($Spec.PatchId)] Internal byte mismatch at 0x{0:x}: expected 0x{1:x2}, found 0x{2:x2}." -f $fileOffset, $expectedByte, $actualByte)
    }

    return [PSCustomObject]@{
        Spec           = $Spec
        State          = $state
        Va             = $va
        FileOffset     = $fileOffset
        UnpatchedBytes = [byte[]]@($Spec.UnpatchedByte)
        PatchedBytes   = [byte[]]@($Spec.PatchedByte)
        AnchorDetails  = $hit.Details
    }
}

function Inspect-AllPatches {
    param(
        [byte[]]$Data,
        [System.Collections.Generic.List[string]]$PatchIds
    )

    $pe = Parse-Pe32Plus -Data $Data
    $statuses = New-Object System.Collections.Generic.List[object]
    foreach ($spec in (Get-SelectedSpecs -PatchIds $PatchIds)) {
        $statuses.Add((Inspect-PatchSite -Data $Data -Pe $pe -Spec $spec))
    }
    return ,$statuses
}

function Get-Sha256Hex {
    param([byte[]]$Data)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Data)
        return ([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Assert-ExactByteDiffs {
    param(
        [byte[]]$Before,
        [byte[]]$After,
        [hashtable]$ExpectedBytes
    )

    if ($Before.Length -ne $After.Length) {
        Throw-PatchError "Self-check failed: file length changed ($($Before.Length) -> $($After.Length))."
    }

    $sortedOffsets = @($ExpectedBytes.Keys | Sort-Object)
    $shaBefore = [System.Security.Cryptography.SHA256]::Create()
    $shaAfter = [System.Security.Cryptography.SHA256]::Create()
    try {
        $cursor = 0
        foreach ($off in $sortedOffsets) {
            if ($off -lt 0 -or $off -ge $Before.Length) {
                Throw-PatchError ("Self-check failed: offset 0x{0:x} out of range." -f $off)
            }
            $expectedVal = [byte]$ExpectedBytes[$off]
            if ($Before[$off] -eq $After[$off] -or $After[$off] -ne $expectedVal) {
                Throw-PatchError ("Self-check failed: byte at 0x{0:x} did not change to 0x{1:x2}." -f $off, $expectedVal)
            }
            $segLen = $off - $cursor
            if ($segLen -gt 0) {
                [void]$shaBefore.TransformBlock($Before, $cursor, $segLen, $null, 0)
                [void]$shaAfter.TransformBlock($After, $cursor, $segLen, $null, 0)
            }
            $cursor = $off + 1
        }
        $tailLen = $Before.Length - $cursor
        if ($tailLen -gt 0) {
            [void]$shaBefore.TransformBlock($Before, $cursor, $tailLen, $null, 0)
            [void]$shaAfter.TransformBlock($After, $cursor, $tailLen, $null, 0)
        }
        $empty = [byte[]]@()
        [void]$shaBefore.TransformFinalBlock($empty, 0, 0)
        [void]$shaAfter.TransformFinalBlock($empty, 0, 0)

        $h1 = [BitConverter]::ToString($shaBefore.Hash)
        $h2 = [BitConverter]::ToString($shaAfter.Hash)
        if ($h1 -ne $h2) {
            Throw-PatchError 'Self-check failed: unexpected modification detected outside target patch offset(s).'
        }
    } finally {
        $shaBefore.Dispose()
        $shaAfter.Dispose()
    }
}

function Assert-TargetNotRunning {
    param([string]$TargetPath)

    $targetNorm = [System.IO.Path]::GetFullPath($TargetPath).ToLowerInvariant()
    $defaultNorm = [System.IO.Path]::GetFullPath($Script:DefaultTarget).ToLowerInvariant()

    $procs = Get-CimInstance -ClassName Win32_Process -Filter "Name='StreamDock.exe'" -ErrorAction SilentlyContinue
    foreach ($proc in $procs) {
        $exePath = $proc.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($exePath)) {
            if ($targetNorm -eq $defaultNorm) {
                Throw-PatchError "StreamDock.exe (PID $($proc.ProcessId)) appears to be running (path unreadable); close Stream Dock before patching."
            }
            continue
        }
        $procNorm = [System.IO.Path]::GetFullPath($exePath).ToLowerInvariant()
        if ($procNorm -eq $targetNorm) {
            Throw-PatchError "StreamDock.exe is currently running (PID $($proc.ProcessId), $exePath); close Stream Dock before patching."
        }
    }
}

function Invoke-AtomicWriteBytes {
    param(
        [string]$TargetPath,
        [byte[]]$Payload
    )

    $parent = Split-Path -Path $TargetPath -Parent
    $leaf = Split-Path -Path $TargetPath -Leaf
    $tmpPath = Join-Path -Path $parent -ChildPath ("{0}.tmp.{1}" -f $leaf, $PID)

    try {
        $fs = [System.IO.File]::Open($tmpPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try {
            $fs.Write($Payload, 0, $Payload.Length)
            $fs.Flush($true)
        } finally {
            $fs.Dispose()
        }
        Move-Item -LiteralPath $tmpPath -Destination $TargetPath -Force
    } catch [System.UnauthorizedAccessException] {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
        Throw-PatchError "Permission denied writing '$TargetPath'. If patching under Program Files, run from an elevated Administrator shell."
    } catch {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Write-StatusReport {
    param(
        [string]$TargetPath,
        [string]$HashHex,
        [System.Collections.Generic.List[object]]$Statuses
    )

    Write-LogLine "Target : $TargetPath"
    Write-LogLine "SHA-256: $HashHex"
    foreach ($st in $Statuses) {
        Write-LogLine ("  - {0}: state={1} VA=0x{2:x} file_offset=0x{3:x} ({4})" -f `
            $st.Spec.PatchId, $st.State, $st.Va, $st.FileOffset, $st.AnchorDetails)
    }
}

$Script:ActiveOutputLog = $OutputLog
if (-not [string]::IsNullOrEmpty($Script:ActiveOutputLog)) {
    [System.IO.File]::WriteAllText($Script:ActiveOutputLog, '', [System.Text.Encoding]::UTF8)
}

try {
    if ($FromBackup -and $Mode -ne 'Revert') {
        Throw-PatchError '-FromBackup is only valid with -Mode Revert.'
    }
    if ($NoBackup -and $Mode -ne 'Apply') {
        Throw-PatchError '-NoBackup is only valid with -Mode Apply.'
    }

    if (-not (Test-Path -LiteralPath $Target -PathType Leaf)) {
        Throw-PatchError "Target file not found: $Target"
    }
    $resolvedTarget = (Resolve-Path -LiteralPath $Target).Path
    $selectedPatchIds = Resolve-PatchIds -ExplicitPatches $Patches -AllPatches ([bool]$All) `
        -WithK1Pro ([bool]$IncludeK1Pro) -WithBackgroundFocus ([bool]$IncludeBackgroundFocus)

    if ($Mode -eq 'Check') {
        $data = [System.IO.File]::ReadAllBytes($resolvedTarget)
        $statuses = Inspect-AllPatches -Data $data -PatchIds $selectedPatchIds
        Write-StatusReport -TargetPath $resolvedTarget -HashHex (Get-Sha256Hex -Data $data) -Statuses $statuses
        exit 0
    }

    if ((-not $NoElevate) -and (-not (Test-IsAdministrator))) {
        if ($ElevatedChild) {
            Throw-PatchError 'UAC elevation failed; process is still not running as Administrator.'
        }

        $hostExe = (Get-Process -Id $PID).Path
        $tmpLog = [System.IO.Path]::GetTempFileName()
        try {
            $argParts = New-Object System.Collections.Generic.List[string]
            $argParts.Add('-NoProfile')
            $argParts.Add('-ExecutionPolicy')
            $argParts.Add('Bypass')
            $argParts.Add('-File')
            $argParts.Add((Format-CliArg $PSCommandPath))
            $argParts.Add('-Target')
            $argParts.Add((Format-CliArg $resolvedTarget))
            $argParts.Add('-Mode')
            $argParts.Add($Mode)
            $argParts.Add('-Patches')
            $argParts.Add((Format-CliArg ($selectedPatchIds -join ',')))
            $argParts.Add('-ElevatedChild')
            $argParts.Add('-OutputLog')
            $argParts.Add((Format-CliArg $tmpLog))
            if ($FromBackup) { $argParts.Add('-FromBackup') }
            if ($NoBackup) { $argParts.Add('-NoBackup') }

            $argString = [string]::Join(' ', $argParts)
            try {
                $proc = Start-Process -FilePath $hostExe -ArgumentList $argString -Verb RunAs -WindowStyle Hidden -PassThru -Wait
            } catch [System.ComponentModel.Win32Exception] {
                if ($_.Exception.NativeErrorCode -eq 1223) {
                    Throw-PatchError 'UAC elevation was canceled by the user.'
                }
                throw
            }

            $logText = if (Test-Path -LiteralPath $tmpLog) {
                [System.IO.File]::ReadAllText($tmpLog, [System.Text.Encoding]::UTF8)
            } else {
                ''
            }
            $exitCode = if ($null -ne $proc) { $proc.ExitCode } else { 1 }
            if (-not [string]::IsNullOrEmpty($logText)) {
                $trimmed = $logText.TrimEnd("`r", "`n")
                if ($exitCode -eq 0) {
                    Write-Output $trimmed
                } else {
                    Write-Error $trimmed
                }
            }
            exit $exitCode
        } finally {
            if (Test-Path -LiteralPath $tmpLog) {
                Remove-Item -LiteralPath $tmpLog -Force -ErrorAction SilentlyContinue
            }
        }
    }

    Assert-TargetNotRunning -TargetPath $resolvedTarget

    if ($Mode -eq 'Apply') {
        $original = [System.IO.File]::ReadAllBytes($resolvedTarget)
        $origHash = Get-Sha256Hex -Data $original
        $statuses = Inspect-AllPatches -Data $original -PatchIds $selectedPatchIds

        $toFlip = @($statuses | Where-Object { $_.State -eq 'unpatched' })
        if ($toFlip.Count -eq 0) {
            Write-LogLine 'Already patched; no changes written.'
            Write-StatusReport -TargetPath $resolvedTarget -HashHex $origHash -Statuses $statuses
            exit 0
        }

        if (-not $NoBackup) {
            $backupPath = "$resolvedTarget.bak"
            if (-not (Test-Path -LiteralPath $backupPath)) {
                try {
                    [System.IO.File]::Copy($resolvedTarget, $backupPath, $false)
                    Write-LogLine "Created backup: $backupPath"
                } catch [System.UnauthorizedAccessException] {
                    Throw-PatchError "Permission denied creating backup '$backupPath'. Run from an elevated Administrator shell."
                }
            } else {
                Write-LogLine "Preserving existing backup: $backupPath"
            }
        }

        $patched = [byte[]]::new($original.Length)
        [Array]::Copy($original, $patched, $original.Length)

        $expectedBytes = @{}
        foreach ($st in $toFlip) {
            if ($st.UnpatchedBytes.Length -ne $st.PatchedBytes.Length) {
                Throw-PatchError "[$($st.Spec.PatchId)] Internal byte length mismatch."
            }
            for ($i = 0; $i -lt $st.UnpatchedBytes.Length; $i++) {
                $off = $st.FileOffset + $i
                $oldB = $st.UnpatchedBytes[$i]
                $newB = $st.PatchedBytes[$i]
                if ($patched[$off] -ne $oldB) {
                    Throw-PatchError ("[$($st.Spec.PatchId)] Pre-write mismatch at 0x{0:x}: expected 0x{1:x2}, found 0x{2:x2}." -f $off, $oldB, $patched[$off])
                }
                if ($oldB -ne $newB) {
                    $patched[$off] = $newB
                    $expectedBytes[$off] = $newB
                }
            }
        }

        Assert-ExactByteDiffs -Before $original -After $patched -ExpectedBytes $expectedBytes

        $verifyStatuses = Inspect-AllPatches -Data $patched -PatchIds $selectedPatchIds
        if (@($verifyStatuses | Where-Object { $_.State -ne 'patched' }).Count -gt 0) {
            Throw-PatchError "Post-patch verification failed: not all selected patches report 'patched'."
        }

        Invoke-AtomicWriteBytes -TargetPath $resolvedTarget -Payload $patched
        $newHash = Get-Sha256Hex -Data ([System.IO.File]::ReadAllBytes($resolvedTarget))

        Write-LogLine "Applied $($expectedBytes.Count) byte change(s)."
        Write-LogLine "Old SHA-256: $origHash"
        Write-LogLine "New SHA-256: $newHash"
        foreach ($st in $verifyStatuses) {
            Write-LogLine ("  - {0}: state={1} VA=0x{2:x} file_offset=0x{3:x}" -f $st.Spec.PatchId, $st.State, $st.Va, $st.FileOffset)
        }
        exit 0
    }

    if ($Mode -eq 'Revert') {
        if ($FromBackup) {
            $backupPath = "$resolvedTarget.bak"
            if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) {
                Throw-PatchError "Backup file not found: $backupPath"
            }
            $bakBytes = [System.IO.File]::ReadAllBytes($backupPath)
            [void](Inspect-AllPatches -Data $bakBytes -PatchIds $selectedPatchIds)
            $curHash = Get-Sha256Hex -Data ([System.IO.File]::ReadAllBytes($resolvedTarget))
            $bakHash = Get-Sha256Hex -Data $bakBytes
            if ($curHash -eq $bakHash) {
                Write-LogLine 'Target already matches backup; no changes written.'
                Write-LogLine "SHA-256: $curHash"
                exit 0
            }
            Invoke-AtomicWriteBytes -TargetPath $resolvedTarget -Payload $bakBytes
            $newHash = Get-Sha256Hex -Data ([System.IO.File]::ReadAllBytes($resolvedTarget))
            Write-LogLine "Restored from backup: $backupPath"
            Write-LogLine "Old SHA-256: $curHash"
            Write-LogLine "New SHA-256: $newHash"
            exit 0
        }

        $current = [System.IO.File]::ReadAllBytes($resolvedTarget)
        $curHash = Get-Sha256Hex -Data $current
        $statuses = Inspect-AllPatches -Data $current -PatchIds $selectedPatchIds

        $toRevert = @($statuses | Where-Object { $_.State -eq 'patched' })
        if ($toRevert.Count -eq 0) {
            Write-LogLine 'Already unpatched; no changes written.'
            Write-StatusReport -TargetPath $resolvedTarget -HashHex $curHash -Statuses $statuses
            exit 0
        }

        $reverted = [byte[]]::new($current.Length)
        [Array]::Copy($current, $reverted, $current.Length)

        $expectedBytes = @{}
        foreach ($st in $toRevert) {
            if ($st.UnpatchedBytes.Length -ne $st.PatchedBytes.Length) {
                Throw-PatchError "[$($st.Spec.PatchId)] Internal byte length mismatch."
            }
            for ($i = 0; $i -lt $st.PatchedBytes.Length; $i++) {
                $off = $st.FileOffset + $i
                $oldB = $st.PatchedBytes[$i]
                $newB = $st.UnpatchedBytes[$i]
                if ($reverted[$off] -ne $oldB) {
                    Throw-PatchError ("[$($st.Spec.PatchId)] Pre-revert mismatch at 0x{0:x}: expected 0x{1:x2}, found 0x{2:x2}." -f $off, $oldB, $reverted[$off])
                }
                if ($oldB -ne $newB) {
                    $reverted[$off] = $newB
                    $expectedBytes[$off] = $newB
                }
            }
        }

        Assert-ExactByteDiffs -Before $current -After $reverted -ExpectedBytes $expectedBytes

        $verifyStatuses = Inspect-AllPatches -Data $reverted -PatchIds $selectedPatchIds
        if (@($verifyStatuses | Where-Object { $_.State -ne 'unpatched' }).Count -gt 0) {
            Throw-PatchError "Post-revert verification failed: not all selected patches report 'unpatched'."
        }

        Invoke-AtomicWriteBytes -TargetPath $resolvedTarget -Payload $reverted
        $newHash = Get-Sha256Hex -Data ([System.IO.File]::ReadAllBytes($resolvedTarget))

        Write-LogLine "Reverted $($expectedBytes.Count) byte change(s)."
        Write-LogLine "Old SHA-256: $curHash"
        Write-LogLine "New SHA-256: $newHash"
        foreach ($st in $verifyStatuses) {
            Write-LogLine ("  - {0}: state={1} VA=0x{2:x} file_offset=0x{3:x}" -f $st.Spec.PatchId, $st.State, $st.Va, $st.FileOffset)
        }
        exit 0
    }
} catch {
    $errMsg = $_.Exception.Message
    if (-not [string]::IsNullOrEmpty($Script:ActiveOutputLog)) {
        [System.IO.File]::AppendAllText($Script:ActiveOutputLog, $errMsg + [Environment]::NewLine, [System.Text.Encoding]::UTF8)
    }
    Write-Error $errMsg
    exit 1
}
