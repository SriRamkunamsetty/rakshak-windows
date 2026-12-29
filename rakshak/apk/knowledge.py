"""Reference tables used by the analyser. Data only, no logic."""

from __future__ import annotations

# capability -> ("class", ("method", ...)); an empty method tuple means any method of the class.
APIS: dict[str, tuple[tuple[str, tuple[str, ...]], ...]] = {
    "sms_send": (("Landroid/telephony/SmsManager;", ("sendTextMessage", "sendMultipartTextMessage",
                                                     "sendDataMessage")),),
    "sms_read": (("Landroid/telephony/SmsMessage;", ("createFromPdu", "getMessageBody",
                                                     "getDisplayMessageBody")),),
    "location": (("Landroid/location/LocationManager;", ("requestLocationUpdates",
                                                         "getLastKnownLocation")),
                 ("Lcom/google/android/gms/location/FusedLocationProviderClient;", ())),
    "audio": (("Landroid/media/MediaRecorder;", ("setAudioSource",)),
              ("Landroid/media/AudioRecord;", ("startRecording",))),
    "camera": (("Landroid/hardware/Camera;", ("open", "takePicture")),
               ("Landroid/hardware/camera2/CameraManager;", ("openCamera",))),
    "screen_capture": (
        ("Landroid/media/projection/MediaProjectionManager;", ("createScreenCaptureIntent",)),
        ("Landroid/media/projection/MediaProjection;", ("createVirtualDisplay",))),
    "overlay": (("Landroid/view/WindowManager;", ("addView",)),),
    "ui_control": (("Landroid/accessibilityservice/AccessibilityService;",
                    ("performGlobalAction", "dispatchGesture")),
                   ("Landroid/view/accessibility/AccessibilityNodeInfo;", ("performAction",))),
    "admin_action": (("Landroid/app/admin/DevicePolicyManager;",
                      ("lockNow", "resetPassword", "wipeData")),),
    "dynamic_code": (("Ldalvik/system/DexClassLoader;", ()),
                     ("Ldalvik/system/InMemoryDexClassLoader;", ()),
                     ("Ldalvik/system/PathClassLoader;", ("<init>",))),
    "reflection": (("Ljava/lang/reflect/Method;", ("invoke",)),),
    "shell": (("Ljava/lang/Runtime;", ("exec",)), ("Ljava/lang/ProcessBuilder;", ("start",))),
    "device_id": (("Landroid/telephony/TelephonyManager;", ("getDeviceId", "getImei",
                                                            "getSubscriberId", "getLine1Number",
                                                            "getSimSerialNumber")),),
    "app_list": (("Landroid/content/pm/PackageManager;", ("getInstalledPackages",
                                                          "getInstalledApplications")),),
    "installer": (("Landroid/content/pm/PackageInstaller;", ("createSession",)),),
    "hide_component": (("Landroid/content/pm/PackageManager;", ("setComponentEnabledSetting",)),),
    "foreground_watch": (("Landroid/app/usage/UsageStatsManager;", ("queryUsageStats", "queryEvents")),),
    "network": (("Ljava/net/URL;", ("openConnection", "openStream")),
                ("Ljava/net/Socket;", ("<init>",)), ("Lokhttp3/OkHttpClient;", ("newCall",))),
    "clipboard": (("Landroid/content/ClipboardManager;", ("getPrimaryClip",)),),
    "js_bridge": (("Landroid/webkit/WebView;", ("addJavascriptInterface",)),),
    "file_url_access": (("Landroid/webkit/WebSettings;", ("setAllowUniversalAccessFromFileURLs",
                                                          "setAllowFileAccessFromFileURLs")),),
}

# capability -> substrings of string constants
STRINGS: dict[str, tuple[str, ...]] = {
    "sms_read": ("content://sms", "content://mms-sms"),
    "contacts": ("content://com.android.contacts", "content://contacts"),
    "call_log": ("content://call_log",),
    "installer": ("application/vnd.android.package-archive",),
    "root_check": ("/system/xbin/su", "/system/bin/su", "com.topjohnwu.magisk"),
    "emulator_check": ("goldfish", "ro.kernel.qemu", "generic_x86"),
    "weak_crypto": ("AES/ECB", "DES/", "RC4"),
}

# Code under these prefixes is treated as third-party library code.
LIBRARIES = ("Landroidx/", "Landroid/support/", "Lcom/google/", "Lkotlin/", "Lkotlinx/",
             "Lokhttp3/", "Lokio/", "Lcom/squareup/", "Lretrofit2/", "Lorg/apache/",
             "Lio/reactivex/", "Lcom/facebook/", "Lcom/bumptech/", "Lorg/jetbrains/",
             "Lio/flutter/", "Lcom/unity3d/",
             "Lorg/acra/", "Lorg/mozilla/", "Lorg/bouncycastle/", "Lorg/spongycastle/",
             "Lorg/conscrypt/", "Lorg/chromium/", "Lorg/greenrobot/", "Lio/netty/", "Lorg/slf4j/")

DANGEROUS_PERMISSIONS = {
    "READ_SMS": "Read your text messages, including one-time passwords",
    "RECEIVE_SMS": "Intercept incoming text messages",
    "SEND_SMS": "Send text messages, which can cost money",
    "READ_CONTACTS": "Read your contact list",
    "WRITE_CONTACTS": "Change your contact list",
    "READ_CALL_LOG": "Read who you called and when",
    "CALL_PHONE": "Make calls without asking",
    "READ_PHONE_STATE": "Read phone identity and call state",
    "READ_PHONE_NUMBERS": "Read your phone number",
    "RECORD_AUDIO": "Record from the microphone",
    "CAMERA": "Take photos and video",
    "ACCESS_FINE_LOCATION": "Know your precise location",
    "ACCESS_COARSE_LOCATION": "Know your approximate location",
    "ACCESS_BACKGROUND_LOCATION": "Track location while not in use",
    "READ_EXTERNAL_STORAGE": "Read your files",
    "WRITE_EXTERNAL_STORAGE": "Change your files",
    "MANAGE_EXTERNAL_STORAGE": "Full access to all files",
    "SYSTEM_ALERT_WINDOW": "Draw over other apps",
    "REQUEST_INSTALL_PACKAGES": "Ask to install other apps",
    "PACKAGE_USAGE_STATS": "See which app is in use",
    "QUERY_ALL_PACKAGES": "See every installed app",
    "WRITE_SETTINGS": "Change system settings",
}

# Brand word in the app name -> package prefixes published by that organisation.
BRANDS = {
    "sbi": ("com.sbi.",), "yono": ("com.sbi.",), "hdfc": ("com.snapwork.hdfc", "com.hdfc"),
    "icici": ("com.csam.icici", "com.icici"), "axis": ("com.axis.",),
    "kotak": ("com.msf.kbank", "com.kotak"), "paytm": ("net.one97.",),
    "phonepe": ("com.phonepe.",), "bhim": ("in.org.npci.",), "aadhaar": ("in.gov.uidai.",),
    "digilocker": ("com.digilocker.",), "umang": ("in.gov.umang.",),
}
BANK_PACKAGES = ("com.sbi.lotusintouch", "com.snapwork.hdfc", "com.csam.icici.bank.imobile",
                 "com.axis.mobile", "com.msf.kbank.mobile", "net.one97.paytm", "com.phonepe.app",
                 "com.google.android.apps.nbu.paisa.user", "in.org.npci.upiapp")

PACKERS = {
    "libjiagu": "Qihoo 360 Jiagu", "libsecexe": "Bangcle", "libsecmain": "Bangcle",
    "libshell-super": "Tencent Legu", "libshella": "Tencent Legu", "libdexhelper": "SecNeo",
    "libbaiduprotect": "Baidu Protect", "libmobisec": "Alibaba", "libapkprotect": "APKProtect",
}
