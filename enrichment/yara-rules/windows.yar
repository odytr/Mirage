/*
 * windows.yar - YARA rules for Windows (PE) malware and tooling.
 *
 * Complements honeypot.yar (Linux/IoT focused). Dionaea captures are ~90%
 * Windows binaries over SMB/SIP, so these add independent detection for the
 * commodity Windows families and post-exploitation tools seen in the wild.
 * Conditions are deliberately conservative (MZ header + 2+ distinctive
 * markers) to keep false positives low on benign PEs.
 */

// Mimikatz (credential dumper)
rule Mimikatz_CredDump
{
    meta:
        description = "Mimikatz credential-dumping tool"
        family      = "Mimikatz"
    strings:
        $mz       = { 4D 5A }
        $name     = "mimikatz" ascii wide nocase
        $sekurlsa = "sekurlsa" ascii wide nocase
        $kiwi     = "gentilkiwi" ascii wide nocase
        $logon    = "logonpasswords" ascii wide nocase
        $kuhl     = "kuhl_m_" ascii
    condition:
        $mz at 0 and 2 of ($name, $sekurlsa, $kiwi, $logon, $kuhl)
}

// Cobalt Strike Beacon (C2)
rule CobaltStrike_Beacon
{
    meta:
        description = "Cobalt Strike Beacon payload"
        family      = "CobaltStrike"
    strings:
        $mz        = { 4D 5A }
        $refl      = "ReflectiveLoader" ascii
        $beacon    = "beacon.dll" ascii nocase
        $beaconx64 = "beacon.x64.dll" ascii nocase
        $pipe      = "\\\\%c%c%c%c%c%c%c%c%c%c%c" ascii
        $msse      = "MSSE-%d-server" ascii
        $fmt       = "%s as %s\\%s: %d" ascii
    condition:
        $mz at 0 and
        (($refl and 1 of ($beacon, $beaconx64, $msse, $fmt)) or
         2 of ($beacon, $beaconx64, $pipe, $msse, $fmt))
}

// Meterpreter / Metasploit payload
rule Meterpreter_Payload
{
    meta:
        description = "Metasploit Meterpreter stager or stage"
        family      = "Meterpreter"
    strings:
        $mz       = { 4D 5A }
        $metsrv   = "metsrv" ascii nocase
        $stdapi   = "stdapi_" ascii
        $core_chan = "core_channel_open" ascii
        $priv     = "priv_passwd" ascii
    condition:
        $mz at 0 and 2 of ($metsrv, $stdapi, $core_chan, $priv)
}

// UPX-packed PE
rule UPX_Packed_PE
{
    meta:
        description = "UPX-packed Windows executable (packer, not a family)"
        family      = "Packed"
    strings:
        $mz   = { 4D 5A }
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upxs = "UPX!" ascii
    condition:
        $mz at 0 and (($upx0 and $upx1) or $upxs)
}

// Windows download-and-execute dropper
rule PE_Download_Exec
{
    meta:
        description = "Windows PE that downloads and runs a secondary payload"
        family      = "PEDropper"
    strings:
        $mz       = { 4D 5A }
        $urldl    = "URLDownloadToFile" ascii nocase
        $winexec  = "WinExec" ascii
        $shellex  = "ShellExecute" ascii
        $certutil = "certutil -urlcache" ascii nocase
        $psdl     = "powershell" ascii nocase
        $createp  = "CreateProcess" ascii
    condition:
        $mz at 0 and
        ($urldl or $certutil) and
        1 of ($winexec, $shellex, $psdl, $createp)
}

// NjRAT / Bladabindi
rule NjRAT_Bladabindi
{
    meta:
        description = "NjRAT / Bladabindi remote access trojan"
        family      = "NjRAT"
    strings:
        $mz     = { 4D 5A }
        $njq8   = "njq8" ascii wide
        $kl     = "[kl]" ascii wide
        $netsh  = "netsh firewall add allowedprogram" ascii wide nocase
        $cmdping = "cmd.exe /k ping" ascii wide nocase
        $sep    = "yyyy-MM-dd" ascii wide
    condition:
        $mz at 0 and ($njq8 or ($kl and 1 of ($netsh, $cmdping, $sep)))
}

// AsyncRAT / Quasar (.NET RAT)
rule DotNet_RAT_AsyncQuasar
{
    meta:
        description = "AsyncRAT or Quasar .NET remote access trojan"
        family      = "AsyncRAT"
    strings:
        $mz       = { 4D 5A }
        $async    = "AsyncClient" ascii wide
        $asyncrat = "AsyncRAT" ascii wide nocase
        $quasar   = "QuasarServer" ascii wide nocase
        $quasarc  = "QuasarClient" ascii wide nocase
    condition:
        $mz at 0 and 1 of ($async, $asyncrat, $quasar, $quasarc)
}

// PowerShell downloader / fileless stager (captured as a script)
rule PowerShell_Downloader
{
    meta:
        description = "PowerShell download-and-execute one-liner / stager"
        family      = "PSDownloader"
    strings:
        $ps      = "powershell" ascii wide nocase
        $dlstr   = "DownloadString" ascii wide nocase
        $dlfile  = "DownloadFile" ascii wide nocase
        $frombase = "FromBase64String" ascii wide nocase
        $iex     = "Invoke-Expression" ascii wide nocase
        $iex2    = "IEX" ascii wide
        $hidden  = "-WindowStyle Hidden" ascii wide nocase
        $enc     = "-EncodedCommand" ascii wide nocase
        $encb    = "-enc " ascii wide nocase
    condition:
        ($dlstr or $dlfile or $frombase or $enc or $encb) and
        ($iex or $iex2 or $hidden or $ps)
}
