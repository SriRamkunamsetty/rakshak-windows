rule Telegram_Bot_Token
{
    meta:
        title = "Telegram bot token embedded in the app"
        severity = "high"
        points = 30
        technique = "T1481"
    strings:
        $url = "api.telegram.org/bot"
        $token = /[0-9]{8,10}:AA[A-Za-z0-9_\-]{33}/
    condition:
        any of them
}

rule Discord_Webhook
{
    meta:
        title = "Discord webhook embedded in the app"
        severity = "high"
        points = 25
        technique = "T1481"
    strings:
        $a = /discord(app)?\.com\/api\/webhooks\/[0-9]+\//
    condition:
        $a
}

rule Known_RAT_Package
{
    meta:
        title = "Class names of a known Android remote access toolkit"
        severity = "critical"
        points = 60
        technique = "T1633"
    strings:
        $ahmyth = "Lahmyth/mine/king/ahmyth/"
        $spynote = "Lyps/eton/application/"
        $androrat = "Lmy/app/client/ProcessCommand;"
        $metasploit = "Lcom/metasploit/stage/"
    condition:
        any of them
}

rule Crypto_Miner
{
    meta:
        title = "Cryptocurrency mining configuration"
        severity = "high"
        points = 35
        technique = "T1496"
    strings:
        $pool = "stratum+tcp://"
        $lib = "coinhive.min.js"
    condition:
        any of them
}

rule Banking_Otp_Forwarder
{
    meta:
        title = "Code that looks for one-time passwords in messages"
        severity = "medium"
        points = 10
        technique = "T1636.004"
    strings:
        $sms = "createFromPdu"
        $a = "OTP" fullword
        $b = "one time password" nocase
    condition:
        $sms and any of ($a, $b)
}
