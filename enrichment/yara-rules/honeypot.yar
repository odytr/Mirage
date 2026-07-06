/*
 * honeypot.yar - YARA rules tuned for Mirage honeypot captures
 * Covers the most common families seen in Cowrie / Dionaea captures.
 */

// Mirai
rule Mirai_Botnet
{
    meta:
        description = "Mirai IoT botnet binary"
        family      = "Mirai"
    strings:
        $elf      = { 7F 45 4C 46 }
        $mirai    = "MIRAI" ascii
        $busybox  = "/bin/busybox" ascii
        $proc_tcp = "/proc/net/tcp" ascii
        $scanner  = "SCANNER" ascii
        $attack   = "ATTACK" ascii
        $telnet   = "telnet" ascii nocase
    condition:
        $elf at 0 and
        $mirai or
        ($busybox and ($proc_tcp or $scanner or $attack or $telnet))
}

// Gafgyt / BASHLITE
rule Gafgyt_Botnet
{
    meta:
        description = "Gafgyt / BASHLITE IoT botnet"
        family      = "Gafgyt"
    strings:
        $elf   = { 7F 45 4C 46 }
        $ping  = "PING" ascii
        $hold  = "HOLD" ascii
        $junk  = "JUNK" ascii
        $udp   = "UDP" ascii
        $tcp   = "TCP" ascii
        $http  = "HTTP" ascii
    condition:
        $elf at 0 and
        ($ping and $hold) or
        ($junk and ($udp or $tcp or $http))
}

// WannaCry
rule WannaCry_Ransomware
{
    meta:
        description = "WannaCry / WanaCrypt0r ransomware"
        family      = "WannaCry"
    strings:
        $mz      = { 4D 5A }
        $wncry   = "WNCRY" ascii
        $wanna   = "WannaDecryptor" ascii wide
        $decrypt = "@WanaDecryptor@" ascii
        $task    = "tasksche.exe" ascii
        $tor     = ".onion" ascii
    condition:
        $mz at 0 and 2 of ($wncry, $wanna, $decrypt, $task, $tor)
}

// XMRig / Crypto Miner
rule XMRig_Miner
{
    meta:
        description = "XMRig or compatible cryptocurrency miner"
        family      = "XMRig"
    strings:
        $xmrig       = "xmrig" ascii nocase
        $stratum     = "stratum+tcp://" ascii
        $stratum_ssl = "stratum+ssl://" ascii
        $monero      = "monero" ascii nocase
        $cryptonight = "cryptonight" ascii nocase
        $donate      = "donate.v2.xmrig.com" ascii
        $pool        = "pool.supportxmr.com" ascii
    condition:
        2 of them
}

// Generic ELF Dropper
rule ELF_Dropper
{
    meta:
        description = "ELF binary that downloads and executes a payload"
        family      = "ELFDropper"
    strings:
        $elf   = { 7F 45 4C 46 }
        $wget  = "wget " ascii
        $curl  = "curl " ascii
        $chmod = "chmod 7" ascii
        $tmp   = "/tmp/" ascii
    condition:
        $elf at 0 and $chmod and $tmp and ($wget or $curl)
}

// Perl ShellBot
rule Perl_ShellBot
{
    meta:
        description = "IRC-controlled Perl shell bot"
        family      = "ShellBot"
    strings:
        $perl    = "#!/usr/bin/perl" ascii
        $irc     = "PRIVMSG" ascii
        $join    = "JOIN" ascii
        $nick    = "NICK" ascii
        $shell   = "/bin/sh" ascii
        $system  = "system(" ascii
    condition:
        $perl and $irc and ($join or $nick) and ($shell or $system)
}

// PHP Web Shell
rule PHP_Webshell
{
    meta:
        description = "PHP web shell / backdoor"
        family      = "WebShell"
    strings:
        $php      = "<?php" ascii nocase
        $eval_b64 = "eval(base64_decode" ascii nocase
        $eval_gz  = "eval(gzinflate" ascii nocase
        $eval_rot = "eval(str_rot13" ascii nocase
        $system   = "system($_" ascii
        $exec     = "exec($_" ascii
        $passthru = "passthru($_" ascii
        $shell    = "shell_exec($_" ascii
        $preg_e   = "preg_replace('/.*/e'" ascii
    condition:
        $php and
        (1 of ($eval_b64, $eval_gz, $eval_rot, $preg_e) or
         2 of ($system, $exec, $passthru, $shell))
}

// Reverse Shell
rule Generic_Reverse_Shell
{
    meta:
        description = "Generic reverse shell payload (bash/python/nc)"
        family      = "ReverseShell"
    strings:
        $bash_tcp  = "bash -i >& /dev/tcp/" ascii
        $bash_udp  = "bash -i >& /dev/udp/" ascii
        $python    = "python -c 'import socket,subprocess" ascii
        $nc_e      = "nc -e /bin/sh" ascii
        $nc_e2     = "nc -e /bin/bash" ascii
        $ncat      = "ncat -e /bin/sh" ascii
        $socat     = "socat exec:'bash -li'" ascii
        $fd_196    = "0<&196;exec 196<>/dev/tcp/" ascii
    condition:
        any of them

}

// Tsunami / Kaiten
rule Tsunami_Kaiten
{
    meta:
        description = "Tsunami / Kaiten DDoS bot"
        family      = "Tsunami"
    strings:
        $elf     = { 7F 45 4C 46 }
        $tsunami = "tsunami" ascii nocase
        $kaiten  = "kaiten" ascii nocase
        $udpflood = "udpflood" ascii nocase
        $synflood = "synflood" ascii nocase
        $privmsg  = "PRIVMSG" ascii
    condition:
        $elf at 0 and
        ($tsunami or $kaiten or
         ($privmsg and ($udpflood or $synflood)))
}

// SSH credential harvester
rule SSH_Credential_Harvester
{
    meta:
        description = "Script that harvests or brute-forces SSH credentials"
        family      = "SSHHarvester"
    strings:
        $paramiko  = "import paramiko" ascii
        $ssh_brute = "ssh.connect(" ascii
        $auth_fail = "AuthenticationException" ascii
    condition:
        $paramiko and ($ssh_brute or $auth_fail)
}
