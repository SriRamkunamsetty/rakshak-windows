rule EICAR_Test_File
{
    meta:
        title = "EICAR antivirus test file"
        severity = "medium"
        points = 45
        technique = "T1204.002"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule PowerShell_Suspicious_Downloader
{
    meta:
        title = "PowerShell download-and-execute cradle"
        severity = "high"
        points = 55
        technique = "T1059.001"
    strings:
        $a = "DownloadString" nocase
        $b = "Invoke-Expression" nocase
        $c = "IEX(" nocase
        $d = "FromBase64String" nocase
        $e = "Net.WebClient" nocase
    condition:
        ($a or $e) and ($b or $c or $d)
}

rule Credential_Dump_Indicators
{
    meta:
        title = "Credential dumping tool strings"
        severity = "critical"
        points = 80
        technique = "T1003.001"
    strings:
        $a = "sekurlsa::logonpasswords" nocase
        $b = "lsadump::sam" nocase
        $c = "comsvcs.dll" nocase
        $d = "MiniDump" nocase
    condition:
        $a or $b or ($c and $d)
}

rule Ransom_Note_Language
{
    meta:
        title = "Possible ransomware note text"
        severity = "high"
        points = 60
        technique = "T1486"
    strings:
        $a = "your files have been encrypted" nocase
        $b = "decrypt your files" nocase
        $c = "bitcoin" nocase
        $d = ".onion" nocase
    condition:
        ($a or $b) and ($c or $d)
}

rule Web_Shell_Script
{
    meta:
        title = "Suspicious web shell pattern"
        severity = "high"
        points = 55
        technique = "T1190"
    strings:
        $php1 = "eval(base64_decode(" nocase
        $php2 = "system($_GET" nocase
        $php3 = "shell_exec($_POST" nocase
        $asp = "eval(Request." nocase
    condition:
        any of them
}

rule Disable_Windows_Recovery_Script
{
    meta:
        title = "Script inhibits Windows recovery or deletes backups"
        severity = "critical"
        points = 70
        technique = "T1490"
    strings:
        $a = "vssadmin delete shadows" nocase
        $b = "wmic shadowcopy delete" nocase
        $c = "bcdedit /set" nocase
        $d = "recoveryenabled no" nocase
    condition:
        $a or $b or ($c and $d)
}
