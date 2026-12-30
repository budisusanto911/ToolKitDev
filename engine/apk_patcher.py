#!/usr/bin/env python3
"""
ToolKitDev - Automated APK Security Patcher & Re-Signer Engine
Closes detected Android APK vulnerabilities automatically by:
1. Decoding APK via apktool (fast resource-only mode or full smali mode when needed)
2. Applying targeted security patches to:
   - AndroidManifest.xml (debuggable, allowBackup, usesCleartextTraffic,
     exported debug/sensitive/unprotected components, excess dangerous permissions)
   - res/xml/network_security_config.xml (cleartext domains, user CA certs)
   - Smali bytecode & resources/assets (weak crypto ciphers, hardcoded secrets, staging/actuator URLs)
3. Rebuilding APK via apktool, aligning via zipalign, and signing with an Enterprise Release
   keystore (v1+v2+v3) via apksigner
4. Re-scanning the patched APK via ApkAnalyzer to verify closed vulnerabilities & updated score
"""

import os
import re
import glob
import json
import zlib
import struct
import shutil
import zipfile
import tempfile
import subprocess
import xml.etree.ElementTree as ET
from urllib.parse import urlparse
from datetime import datetime
from typing import Dict, Any, List, Optional, Set, Tuple

from engine.apk_analyzer import ApkAnalyzer, DANGEROUS_PERMISSIONS, SECRET_PATTERNS

ANDROID_NS = "http://schemas.android.com/apk/res/android"
ANDROID_ATTR = f"{{{ANDROID_NS}}}"

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYSTORE_DIR = os.path.join(BASE_DIR, "build", "keystore")
FRAMEWORK_DIR = os.path.join(BASE_DIR, "build", "apktool-framework")
TOOLS_DIR = os.path.join(BASE_DIR, "build", "tools")
LOCAL_APKTOOL_JAR = os.path.join(TOOLS_DIR, "apktool.jar")
LOCAL_BUNDLETOOL_JAR = os.path.join(TOOLS_DIR, "bundletool.jar")
KEYSTORE_PATH = os.path.join(KEYSTORE_DIR, "toolkitdev-release.jks")
KEYSTORE_ALIAS = "toolkitdev-release"
KEYSTORE_PASS = "toolkitdev123"
RUNTIME_GUARD_PREBUILT_DIR = os.path.join(BASE_DIR, "engine", "runtime_guard", "prebuilt")
RUNTIME_GUARD_PREBUILT_LIB = os.path.join(RUNTIME_GUARD_PREBUILT_DIR, "lib")
RUNTIME_GUARD_PREBUILT_SMALI = os.path.join(RUNTIME_GUARD_PREBUILT_DIR, "smali")
RUNTIME_GUARD_PREBUILT_DEX = os.path.join(RUNTIME_GUARD_PREBUILT_DIR, "guard.dex")

# Map of supported automated fixes and whether they require full smali decoding
FIX_CATALOG: Dict[str, Dict[str, Any]] = {
    "debuggable": {
        "label": "Disable android:debuggable",
        "needs_smali": False,
        "category": "Manifest",
    },
    "allow_backup": {
        "label": "Disable android:allowBackup",
        "needs_smali": False,
        "category": "Manifest",
    },
    "uses_cleartext_traffic": {
        "label": "Disable android:usesCleartextTraffic",
        "needs_smali": False,
        "category": "Manifest",
    },
    "cleartext_domains": {
        "label": "Enforce HTTPS in Network Security Config",
        "needs_smali": False,
        "category": "Network Security",
    },
    "trusts_user_certs": {
        "label": "Remove User CA Trust Anchors",
        "needs_smali": False,
        "category": "Network Security",
    },
    "debug_activities": {
        "label": "Close Exported Debug Activities",
        "needs_smali": False,
        "category": "Manifest",
    },
    "sensitive_activities": {
        "label": "Close Exported Sensitive Activities",
        "needs_smali": False,
        "category": "Manifest",
    },
    "exported_components": {
        "label": "Close Unprotected Exported Components",
        "needs_smali": False,
        "category": "Manifest",
    },
    "dangerous_permissions": {
        "label": "Prune Excess Dangerous Permissions",
        "needs_smali": False,
        "category": "Permissions",
    },
    "debug_signed": {
        "label": "Re-Sign APK with Release Certificate",
        "needs_smali": False,
        "category": "Signature",
    },
    "weak_crypto": {
        "label": "Upgrade Weak Ciphers (Blowfish/ECB/DES -> AES/GCM)",
        "needs_smali": True,
        "category": "Bytecode",
    },
    "hardcoded_secrets": {
        "label": "Redact Hardcoded Secrets & API Keys",
        "needs_smali": True,
        "category": "Bytecode & Resources",
    },
    "staging_endpoints": {
        "label": "Neutralize Hardcoded Staging / Actuator Endpoints",
        "needs_smali": True,
        "category": "Bytecode & Resources",
    },
    "missing_anti_tamper": {
        "label": "Inject RuntimeGuard v3.1 (Zero-Touch DEX / Baseline-Profile Safe, Post-First-Frame Idle RASP, Policy Matrix & Perf Monitor)",
        "needs_smali": False,
        "category": "Anti-Tamper / Runtime Guard",
    },
    "obfuscate_structure": {
        "label": "Flatten & Obfuscate APK Resource Paths (aapt2 + Strip Metadata)",
        "needs_smali": False,
        "category": "Anti-Reverse-Engineering",
    },
}

# Permissions prioritized for pruning when dangerous permission count exceeds 5
PRUNE_PRIORITY_PERMISSIONS = [
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.CALL_PHONE",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.GET_ACCOUNTS",
    "android.permission.BODY_SENSORS",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.CAMERA",
    "android.permission.POST_NOTIFICATIONS",
]

DEBUG_ACTIVITY_RE = re.compile(
    r"(MoEDebuggerActivity|Flipper|Chucker|LeakCanary|DebugActivity|TestActivity|DevActivity)",
    re.IGNORECASE,
)
SENSITIVE_ACTIVITY_RE = re.compile(
    r".*(?:Payment|Checkout|Ovo|Dana|Gopay|Shopee|Binding|Wallet|Pin|Otp|Auth|Transaction|Transfer|ShoppingAssistant).*Activity",
    re.IGNORECASE,
)

RUNTIME_GUARD_SMALI = r""".class public Lcom/toolkitdev/security/RuntimeGuard;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"


# direct methods
.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method private static fileExists(Ljava/lang/String;)Z
    .locals 1
    .param p0, "path"    # Ljava/lang/String;

    new-instance v0, Ljava/io/File;

    invoke-direct {v0, p0}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0}, Ljava/io/File;->exists()Z

    move-result v0

    return v0
.end method

.method public static isDeviceRooted()Z
    .locals 5

    const/4 v0, 0x1

    const-string v1, "/system/bin/su"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_0

    return v0

    :cond_0
    const-string v1, "/system/xbin/su"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_1

    return v0

    :cond_1
    const-string v1, "/sbin/su"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_2

    return v0

    :cond_2
    const-string v1, "/data/local/xbin/su"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_3

    return v0

    :cond_3
    const-string v1, "/system/app/Superuser.apk"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_4

    return v0

    :cond_4
    const-string v1, "/sbin/.magisk"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_5

    return v0

    :cond_5
    const-string v1, "/data/adb/magisk"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_6

    return v0

    :cond_6
    const-string v1, "/data/adb/ksu"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_7

    return v0

    :cond_7
    const-string v1, "/data/adb/apatch"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_8

    return v0

    :cond_8
    sget-object v1, Landroid/os/Build;->TAGS:Ljava/lang/String;

    if-eqz v1, :cond_9

    const-string v2, "test-keys"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-eqz v2, :cond_9

    return v0

    :cond_9
    # Anti-Hide-Root: Inspect /proc/self/mounts for Magisk, KernelSU, APatch, debug_ramdisk
    :try_start_0
    new-instance v1, Ljava/io/BufferedReader;

    new-instance v2, Ljava/io/FileReader;

    const-string v3, "/proc/self/mounts"

    invoke-direct {v2, v3}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v1, v2}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    :cond_a
    invoke-virtual {v1}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v2

    if-eqz v2, :cond_c

    invoke-virtual {v2}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v2

    const-string v3, "magisk"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_b

    const-string v3, "ksu"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_b

    const-string v3, "apatch"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_b

    const-string v3, "debug_ramdisk"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_b

    const-string v3, "core/mirror"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-eqz v3, :cond_a

    :cond_b
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V

    return v0

    :cond_c
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    const/4 v4, 0x0

    return v4
.end method

.method public static isHookFrameworkDetected()Z
    .locals 5

    const/4 v0, 0x1

    # 1. Inspect /proc/self/maps for Frida, Zygisk, LSPosed, EdXposed, Riru, Substrate
    :try_start_0
    new-instance v1, Ljava/io/BufferedReader;

    new-instance v2, Ljava/io/FileReader;

    const-string v3, "/proc/self/maps"

    invoke-direct {v2, v3}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v1, v2}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    :cond_0
    invoke-virtual {v1}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v2

    if-eqz v2, :cond_2

    invoke-virtual {v2}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v2

    const-string v3, "frida-agent"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "frida-server"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "gumjs"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "libfrida"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "libzygisk"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "lsposed"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "edxposed"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "riru"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "substrate"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_1

    const-string v3, "libgadget"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-eqz v3, :cond_0

    :cond_1
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V

    return v0

    :cond_2
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    # 2. Inspect /proc/net/tcp for Frida default port 27042 (0x69A2)
    :catch_0
    :try_start_1
    new-instance v1, Ljava/io/BufferedReader;

    new-instance v2, Ljava/io/FileReader;

    const-string v3, "/proc/net/tcp"

    invoke-direct {v2, v3}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v1, v2}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    :cond_3
    invoke-virtual {v1}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v2

    if-eqz v2, :cond_5

    const-string v3, ":69A2"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-nez v3, :cond_4

    const-string v3, "27042"

    invoke-virtual {v2, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v3

    if-eqz v3, :cond_3

    :cond_4
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V

    return v0

    :cond_5
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_1
    .catch Ljava/lang/Throwable; {:try_start_1 .. :try_end_1} :catch_1

    # 3. Runtime check for XposedBridge / LSPosed class loader presence
    :catch_1
    :try_start_2
    const-string v1, "de.robv.android.xposed.XposedBridge"

    invoke-static {v1}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    return v0
    :try_end_2
    .catch Ljava/lang/Throwable; {:try_start_2 .. :try_end_2} :catch_2

    :catch_2
    const/4 v4, 0x0

    return v4
.end method

.method public static isEmulatorDetected()Z
    .locals 3

    const/4 v0, 0x1

    const-string v1, "/dev/qemu_pipe"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_0

    return v0

    :cond_0
    const-string v1, "/dev/socket/qemud"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_1

    return v0

    :cond_1
    sget-object v1, Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;

    if-eqz v1, :cond_3

    invoke-virtual {v1}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v1

    const-string v2, "goldfish"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_2

    const-string v2, "ranchu"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_2

    const-string v2, "qemu"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_2

    const-string v2, "sdk_gphone"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-eqz v2, :cond_3

    :cond_2
    return v0

    :cond_3
    sget-object v1, Landroid/os/Build;->HARDWARE:Ljava/lang/String;

    if-eqz v1, :cond_5

    invoke-virtual {v1}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v1

    const-string v2, "goldfish"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "ranchu"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "vbox86p"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "nox"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-eqz v2, :cond_5

    :cond_4
    return v0

    :cond_5
    sget-object v1, Landroid/os/Build;->MODEL:Ljava/lang/String;

    if-eqz v1, :cond_7

    invoke-virtual {v1}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v1

    const-string v2, "sdk_gphone"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_6

    const-string v2, "genymotion"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_6

    const-string v2, "bluestacks"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_6

    const-string v2, "ldplayer"

    invoke-virtual {v1, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-eqz v2, :cond_7

    :cond_6
    return v0

    :cond_7
    const/4 v2, 0x0

    return v2
.end method

.method public static isTracerOrDebuggerAttached()Z
    .locals 5

    const/4 v0, 0x1

    invoke-static {}, Landroid/os/Debug;->isDebuggerConnected()Z

    move-result v1

    if-nez v1, :cond_0

    invoke-static {}, Landroid/os/Debug;->waitingForDebugger()Z

    move-result v1

    if-eqz v1, :cond_1

    :cond_0
    return v0

    :cond_1
    # Kernel procfs TracerPid check (catches ptrace / Frida / GDB attach even when Java Debug API is bypassed)
    :try_start_0
    new-instance v1, Ljava/io/BufferedReader;

    new-instance v2, Ljava/io/FileReader;

    const-string v3, "/proc/self/status"

    invoke-direct {v2, v3}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v1, v2}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    :cond_2
    invoke-virtual {v1}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v2

    if-eqz v2, :cond_3

    const-string v3, "TracerPid:"

    invoke-virtual {v2, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v3

    if-eqz v3, :cond_2

    const/16 v3, 0xa

    invoke-virtual {v2, v3}, Ljava/lang/String;->substring(I)Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v2

    const-string v3, "0"

    invoke-virtual {v2, v3}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v3

    if-nez v3, :cond_3

    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V

    return v0

    :cond_3
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    const/4 v4, 0x0

    return v4
.end method

.method private static hasPackage(Landroid/content/Context;Ljava/lang/String;)Z
    .locals 3
    .param p0, "ctx"    # Landroid/content/Context;
    .param p1, "pkg"    # Ljava/lang/String;

    const/4 v0, 0x0

    if-nez p0, :cond_0

    return v0

    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object v1

    invoke-virtual {v1, p1, v0}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;

    const/4 v2, 0x1

    return v2
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    return v0
.end method

.method private static getProp(Ljava/lang/String;)Ljava/lang/String;
    .locals 5
    .param p0, "key"    # Ljava/lang/String;

    :try_start_0
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;

    move-result-object v0

    const/4 v1, 0x2

    new-array v1, v1, [Ljava/lang/String;

    const/4 v2, 0x0

    const-string v3, "getprop"

    aput-object v3, v1, v2

    const/4 v2, 0x1

    aput-object p0, v1, v2

    invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec([Ljava/lang/String;)Ljava/lang/Process;

    move-result-object v0

    new-instance v1, Ljava/io/BufferedReader;

    new-instance v2, Ljava/io/InputStreamReader;

    invoke-virtual {v0}, Ljava/lang/Process;->getInputStream()Ljava/io/InputStream;

    move-result-object v3

    invoke-direct {v2, v3}, Ljava/io/InputStreamReader;-><init>(Ljava/io/InputStream;)V

    invoke-direct {v1, v2}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    invoke-virtual {v1}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V

    if-eqz v2, :cond_0

    invoke-virtual {v2}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v2

    return-object v2
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    :cond_0
    const-string v4, ""

    return-object v4
.end method

.method public static isMagiskOrRootAppInstalled(Landroid/content/Context;)Z
    .locals 2
    .param p0, "ctx"    # Landroid/content/Context;

    const/4 v0, 0x1

    const-string v1, "com.topjohnwu.magisk"

    invoke-static {p0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->hasPackage(Landroid/content/Context;Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_0

    return v0

    :cond_0
    const-string v1, "io.github.vvb2060.magisk"

    invoke-static {p0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->hasPackage(Landroid/content/Context;Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_1

    return v0

    :cond_1
    const-string v1, "me.weishu.kernelsu"

    invoke-static {p0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->hasPackage(Landroid/content/Context;Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_2

    return v0

    :cond_2
    const-string v1, "me.bmax.apatch"

    invoke-static {p0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->hasPackage(Landroid/content/Context;Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_3

    return v0

    :cond_3
    const-string v1, "org.lsposed.manager"

    invoke-static {p0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->hasPackage(Landroid/content/Context;Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_4

    return v0

    :cond_4
    const-string v1, "eu.chainfire.supersu"

    invoke-static {p0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->hasPackage(Landroid/content/Context;Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_5

    return v0

    :cond_5
    # Check bootloader unlocked / verified boot state (orange / flash.locked=0)
    const-string v1, "ro.boot.verifiedbootstate"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v1

    const-string p0, "orange"

    invoke-virtual {p0, v1}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_6

    return v0

    :cond_6
    const-string v1, "ro.boot.flash.locked"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v1

    const-string p0, "0"

    invoke-virtual {p0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v1

    if-eqz v1, :cond_7

    return v0

    :cond_7
    const-string v1, "ro.boot.vbmeta.device_state"

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v1

    const-string p0, "unlocked"

    invoke-virtual {p0, v1}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z

    move-result v1

    if-eqz v1, :cond_8

    return v0

    :cond_8
    # Check "which su" execution
    :try_start_0
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;

    move-result-object v1

    const-string p0, "which su"

    invoke-virtual {v1, p0}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;

    move-result-object v1

    new-instance p0, Ljava/io/BufferedReader;

    new-instance v0, Ljava/io/InputStreamReader;

    invoke-virtual {v1}, Ljava/lang/Process;->getInputStream()Ljava/io/InputStream;

    move-result-object v1

    invoke-direct {v0, v1}, Ljava/io/InputStreamReader;-><init>(Ljava/io/InputStream;)V

    invoke-direct {p0, v0}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    invoke-virtual {p0}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {p0}, Ljava/io/BufferedReader;->close()V

    if-eqz v1, :cond_9

    invoke-virtual {v1}, Ljava/lang/String;->length()I

    move-result v1

    if-lez v1, :cond_9

    const/4 v0, 0x1

    return v0
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    :cond_9
    const/4 v0, 0x0

    return v0
.end method

.method public static detectThreat(Landroid/content/Context;)Ljava/lang/String;
    .locals 1
    .param p0, "ctx"    # Landroid/content/Context;

    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isDeviceRooted()Z

    move-result v0

    if-nez v0, :cond_0

    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->isMagiskOrRootAppInstalled(Landroid/content/Context;)Z

    move-result v0

    if-eqz v0, :cond_1

    :cond_0
    const-string v0, "Perangkat Root / Magisk / KernelSU / Bootloader Unlocked terdeteksi"

    return-object v0

    :cond_1
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isHookFrameworkDetected()Z

    move-result v0

    if-eqz v0, :cond_2

    const-string v0, "Framework Hooking (Frida / LSPosed / Zygisk / Xposed) terdeteksi"

    return-object v0

    :cond_2
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isEmulatorDetected()Z

    move-result v0

    if-eqz v0, :cond_3

    const-string v0, "Lingkungan Emulator / Virtual Device terdeteksi"

    return-object v0

    :cond_3
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isTracerOrDebuggerAttached()Z

    move-result v0

    if-eqz v0, :cond_4

    const-string v0, "Debugger / Tracer aktif terdeteksi pada perangkat"

    return-object v0

    :cond_4
    const/4 v0, 0x0

    return-object v0
.end method

.method public static terminateApp()V
    .locals 1

    invoke-static {}, Landroid/os/Process;->myPid()I

    move-result v0

    invoke-static {v0}, Landroid/os/Process;->killProcess(I)V

    const/4 v0, 0x0

    invoke-static {v0}, Ljava/lang/System;->exit(I)V

    return-void
.end method

.method public static enforceSecurity(Landroid/content/Context;)V
    .locals 4
    .param p0, "ctx"    # Landroid/content/Context;

    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->detectThreat(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v0

    if-nez v0, :cond_0

    return-void

    :cond_0
    const-string v1, "ToolKitDevGuard"

    invoke-static {v1, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    if-eqz p0, :cond_2

    :try_start_0
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v2, "Perangkat Anda terdeteksi memiliki masalah keamanan:\n\n\u2022 "

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    const-string v2, "\n\nDemi melindungi data dan transaksi Anda, aplikasi tidak dapat dijalankan pada perangkat ini."

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    instance-of v2, p0, Landroid/app/Activity;

    if-eqz v2, :cond_1

    new-instance v2, Landroid/app/AlertDialog$Builder;

    const v3, 0x10302d1

    invoke-direct {v2, p0, v3}, Landroid/app/AlertDialog$Builder;-><init>(Landroid/content/Context;I)V

    const-string v3, "\u26a0\ufe0f Peringatan Keamanan Perangkat"

    invoke-virtual {v2, v3}, Landroid/app/AlertDialog$Builder;->setTitle(Ljava/lang/CharSequence;)Landroid/app/AlertDialog$Builder;

    invoke-virtual {v2, v1}, Landroid/app/AlertDialog$Builder;->setMessage(Ljava/lang/CharSequence;)Landroid/app/AlertDialog$Builder;

    const/4 v3, 0x0

    invoke-virtual {v2, v3}, Landroid/app/AlertDialog$Builder;->setCancelable(Z)Landroid/app/AlertDialog$Builder;

    const-string v3, "Keluar Aplikasi"

    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$ExitListener;

    invoke-direct {v1}, Lcom/toolkitdev/security/RuntimeGuard$ExitListener;-><init>()V

    invoke-virtual {v2, v3, v1}, Landroid/app/AlertDialog$Builder;->setPositiveButton(Ljava/lang/CharSequence;Landroid/content/DialogInterface$OnClickListener;)Landroid/app/AlertDialog$Builder;

    invoke-virtual {v2}, Landroid/app/AlertDialog$Builder;->show()Landroid/app/AlertDialog;

    return-void

    :cond_1
    const/4 v2, 0x1

    invoke-static {p0, v1, v2}, Landroid/widget/Toast;->makeText(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;

    move-result-object v2

    invoke-virtual {v2}, Landroid/widget/Toast;->show()V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    :cond_2
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->terminateApp()V

    return-void
.end method
.method public static install(Landroid/content/Context;)V
    .locals 2
    .param p0, "ctx"    # Landroid/content/Context;

    if-nez p0, :cond_0

    return-void

    :cond_0
    :try_start_0
    instance-of v0, p0, Landroid/app/Application;

    if-eqz v0, :cond_1

    move-object v0, p0

    check-cast v0, Landroid/app/Application;

    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$GuardCallbacks;

    invoke-direct {v1}, Lcom/toolkitdev/security/RuntimeGuard$GuardCallbacks;-><init>()V

    invoke-virtual {v0, v1}, Landroid/app/Application;->registerActivityLifecycleCallbacks(Landroid/app/Application$ActivityLifecycleCallbacks;)V

    return-void

    :cond_1
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->enforceSecurity(Landroid/content/Context;)V
    :try_end_0
    .catch Ljava/lang/Throwable; {:try_start_0 .. :try_end_0} :catch_0

    :catch_0
    return-void
.end method
"""

RUNTIME_GUARD_CALLBACKS_SMALI = r""".class public Lcom/toolkitdev/security/RuntimeGuard$GuardCallbacks;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Landroid/app/Application$ActivityLifecycleCallbacks;


# direct methods
.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public onActivityCreated(Landroid/app/Activity;Landroid/os/Bundle;)V
    .locals 0

    return-void
.end method

.method public onActivityStarted(Landroid/app/Activity;)V
    .locals 0

    return-void
.end method

.method public onActivityResumed(Landroid/app/Activity;)V
    .locals 0
    .param p1, "activity"    # Landroid/app/Activity;

    invoke-static {p1}, Lcom/toolkitdev/security/RuntimeGuard;->enforceSecurity(Landroid/content/Context;)V

    return-void
.end method

.method public onActivityPaused(Landroid/app/Activity;)V
    .locals 0

    return-void
.end method

.method public onActivityStopped(Landroid/app/Activity;)V
    .locals 0

    return-void
.end method

.method public onActivitySaveInstanceState(Landroid/app/Activity;Landroid/os/Bundle;)V
    .locals 0

    return-void
.end method

.method public onActivityDestroyed(Landroid/app/Activity;)V
    .locals 0

    return-void
.end method
"""

RUNTIME_GUARD_EXIT_LISTENER_SMALI = r""".class public Lcom/toolkitdev/security/RuntimeGuard$ExitListener;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Landroid/content/DialogInterface$OnClickListener;


# direct methods
.method public constructor <init>()V
    .locals 0

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public onClick(Landroid/content/DialogInterface;I)V
    .locals 0
    .param p1, "dialog"    # Landroid/content/DialogInterface;
    .param p2, "which"    # I

    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->terminateApp()V

    return-void
.end method
"""


GUARD_FLAG_BITS: Dict[str, int] = {
    "block_root": 1 << 0,
    "block_root_mount": 1 << 1,
    "block_hidden_root": 1 << 2,
    "block_bootloader_tee": 1 << 3,
    "block_hook_framework": 1 << 4,
    "block_debugger": 1 << 5,
    "block_emulator": 1 << 6,
    "block_selinux": 1 << 7,
    "block_memory_hook": 1 << 8,
    "block_frida": 1 << 9,
    "block_usb_debugging": 1 << 10,
    "block_dev_options": 1 << 11,
}

DEFAULT_GUARD_CONFIG: Dict[str, Any] = {
    "mode": "enforce",
    "deployment_mode": "on_device",
    "scan_cooldown_ms": 60000,
    "perf_monitor_enabled": True,
    "check_tee_attestation": True,
    "app_sealing": True,
    "toggles": {
        "block_root": True,
        "block_root_mount": True,
        "block_hidden_root": True,
        "block_bootloader_tee": True,
        "block_hook_framework": True,
        "block_debugger": True,
        "block_emulator": True,
        "block_selinux": True,
        "block_memory_hook": True,
        "block_frida": True,
        "block_usb_debugging": False,
        "block_dev_options": False,
    },
    "whitelist_device_hashes": [],
    "whitelist_user_ids": [],
    "whitelist_device_rules": {},
    "whitelist_allow_toggles": {
        "block_usb_debugging": True,
        "block_dev_options": True,
        "block_emulator": True,
        "block_debugger": True,
        "block_root": True,
        "block_root_mount": True,
        "block_hidden_root": True,
        "block_bootloader_tee": True,
        "block_hook_framework": True,
        "block_selinux": True,
        "block_memory_hook": True,
        "block_frida": True,
    },
    "remote_policy_url": "",
    "telemetry_url": "",
}


def build_guard_config_payload(guard_config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Normalize user-provided guard_config into the compact JSON payload embedded in assets/tkd_guard_config.json."""
    cfg = guard_config if isinstance(guard_config, dict) else {}
    toggles = dict(DEFAULT_GUARD_CONFIG["toggles"])
    if isinstance(cfg.get("toggles"), dict):
        for k, v in cfg["toggles"].items():
            if k in GUARD_FLAG_BITS:
                toggles[k] = bool(v)

    policy_mask = 0
    for k, bit in GUARD_FLAG_BITS.items():
        if toggles.get(k, False):
            policy_mask |= bit

    allow_toggles = dict(DEFAULT_GUARD_CONFIG["whitelist_allow_toggles"])
    if isinstance(cfg.get("whitelist_allow_toggles"), dict):
        for k, v in cfg["whitelist_allow_toggles"].items():
            if k in GUARD_FLAG_BITS:
                allow_toggles[k] = bool(v)

    whitelist_allow_mask = 0
    for k, bit in GUARD_FLAG_BITS.items():
        if allow_toggles.get(k, False):
            whitelist_allow_mask |= bit

    mode = str(cfg.get("mode", DEFAULT_GUARD_CONFIG["mode"])).strip().lower()
    if mode not in ("enforce", "warn", "monitor"):
        mode = "enforce"

    try:
        cooldown = int(cfg.get("scan_cooldown_ms", DEFAULT_GUARD_CONFIG["scan_cooldown_ms"]))
    except Exception:
        cooldown = 60000
    cooldown = max(5000, min(600000, cooldown))

    dev_hashes = [
        str(x).strip().lower()
        for x in (cfg.get("whitelist_device_hashes") or [])
        if str(x).strip()
    ]
    user_ids = [
        str(x).strip()
        for x in (cfg.get("whitelist_user_ids") or [])
        if str(x).strip()
    ]

    deployment_mode = str(cfg.get("deployment_mode", "on_device")).strip().lower()
    remote_url = str(cfg.get("remote_policy_url") or "").strip() if deployment_mode == "hybrid_service" else ""
    telemetry_url = str(cfg.get("telemetry_url") or "").strip()

    return {
        "version": "3.1",
        "policy_mask": policy_mask,
        "check_tee_attestation": bool(cfg.get("check_tee_attestation", toggles.get("block_bootloader_tee", True))),
        "app_sealing": bool(cfg.get("app_sealing", DEFAULT_GUARD_CONFIG["app_sealing"])),
        "mode": mode,
        "deployment_mode": deployment_mode,
        "scan_cooldown_ms": cooldown,
        "perf_monitor_enabled": bool(cfg.get("perf_monitor_enabled", True)),
        "whitelist_allow_mask": whitelist_allow_mask,
        "whitelist_device_hashes": dev_hashes,
        "whitelist_user_ids": user_ids,
        "remote_policy_url": remote_url,
        "telemetry_url": telemetry_url,
        "toggles": toggles,
    }


def _derive_seal_key(pkg_name: str) -> bytes:
    """Derive 256-bit ChaCha20 key matching native tkdguard.c derive_seal_key() bit-for-bit."""
    masked_seed = [
        0xC7, 0x91, 0x3B, 0x5E, 0xA2, 0x4D, 0x88, 0x19,
        0x6F, 0xD3, 0x24, 0xB0, 0x51, 0xE8, 0x7A, 0x0C,
        0x94, 0x3F, 0xC1, 0x62, 0x15, 0xAA, 0x47, 0xDF,
        0x83, 0x29, 0xF6, 0x58, 0x0E, 0xB7, 0x64, 0x9D,
    ]
    key = [(masked_seed[i] ^ ((i * 37 + 0x5A) & 0xFF)) for i in range(32)]
    if pkg_name:
        for i, b in enumerate(pkg_name.encode("utf-8")):
            key[i & 31] ^= (b + ((i * 13) & 0xFF)) & 0xFF
            key[(i + 7) & 31] = (key[(i + 7) & 31] + b * 31) & 0xFF
    for r in range(4):
        for i in range(32):
            prev_b = key[(i + 31) & 31]
            next_b = key[(i + 1) & 31]
            key[i] = ((key[i] ^ prev_b) + next_b + ((r * 17 + i) & 0xFF)) & 0xFF
    return bytes(key)


def _chacha20_xor(key: bytes, nonce: bytes, counter: int, data: bytes) -> bytes:
    """RFC 8439 ChaCha20 XOR stream cipher matching native tkdguard.c bit-for-bit."""
    M32 = 0xFFFFFFFF
    k_words = struct.unpack("<8I", key)
    n_words = struct.unpack("<3I", nonce)
    base = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        k_words[0], k_words[1], k_words[2], k_words[3],
        k_words[4], k_words[5], k_words[6], k_words[7],
        counter & M32, n_words[0], n_words[1], n_words[2],
    ]
    out = bytearray(len(data))
    mv = memoryview(data)
    pack16 = struct.Struct("<16I").pack
    from_bytes = int.from_bytes
    off = 0
    total = len(data)
    ctr = counter & M32

    while off < total:
        x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15 = (
            base[0], base[1], base[2], base[3],
            base[4], base[5], base[6], base[7],
            base[8], base[9], base[10], base[11],
            ctr, base[13], base[14], base[15],
        )
        for _ in range(10):
            # Column rounds
            x0 = (x0 + x4) & M32; x12 ^= x0; x12 = ((x12 << 16) | (x12 >> 16)) & M32
            x8 = (x8 + x12) & M32; x4 ^= x8; x4 = ((x4 << 12) | (x4 >> 20)) & M32
            x0 = (x0 + x4) & M32; x12 ^= x0; x12 = ((x12 << 8) | (x12 >> 24)) & M32
            x8 = (x8 + x12) & M32; x4 ^= x8; x4 = ((x4 << 7) | (x4 >> 25)) & M32

            x1 = (x1 + x5) & M32; x13 ^= x1; x13 = ((x13 << 16) | (x13 >> 16)) & M32
            x9 = (x9 + x13) & M32; x5 ^= x9; x5 = ((x5 << 12) | (x5 >> 20)) & M32
            x1 = (x1 + x5) & M32; x13 ^= x1; x13 = ((x13 << 8) | (x13 >> 24)) & M32
            x9 = (x9 + x13) & M32; x5 ^= x9; x5 = ((x5 << 7) | (x5 >> 25)) & M32

            x2 = (x2 + x6) & M32; x14 ^= x2; x14 = ((x14 << 16) | (x14 >> 16)) & M32
            x10 = (x10 + x14) & M32; x6 ^= x10; x6 = ((x6 << 12) | (x6 >> 20)) & M32
            x2 = (x2 + x6) & M32; x14 ^= x2; x14 = ((x14 << 8) | (x14 >> 24)) & M32
            x10 = (x10 + x14) & M32; x6 ^= x10; x6 = ((x6 << 7) | (x6 >> 25)) & M32

            x3 = (x3 + x7) & M32; x15 ^= x3; x15 = ((x15 << 16) | (x15 >> 16)) & M32
            x11 = (x11 + x15) & M32; x7 ^= x11; x7 = ((x7 << 12) | (x7 >> 20)) & M32
            x3 = (x3 + x7) & M32; x15 ^= x3; x15 = ((x15 << 8) | (x15 >> 24)) & M32
            x11 = (x11 + x15) & M32; x7 ^= x11; x7 = ((x7 << 7) | (x7 >> 25)) & M32

            # Diagonal rounds
            x0 = (x0 + x5) & M32; x15 ^= x0; x15 = ((x15 << 16) | (x15 >> 16)) & M32
            x10 = (x10 + x15) & M32; x5 ^= x10; x5 = ((x5 << 12) | (x5 >> 20)) & M32
            x0 = (x0 + x5) & M32; x15 ^= x0; x15 = ((x15 << 8) | (x15 >> 24)) & M32
            x10 = (x10 + x15) & M32; x5 ^= x10; x5 = ((x5 << 7) | (x5 >> 25)) & M32

            x1 = (x1 + x6) & M32; x12 ^= x1; x12 = ((x12 << 16) | (x12 >> 16)) & M32
            x11 = (x11 + x12) & M32; x6 ^= x11; x6 = ((x6 << 12) | (x6 >> 20)) & M32
            x1 = (x1 + x6) & M32; x12 ^= x1; x12 = ((x12 << 8) | (x12 >> 24)) & M32
            x11 = (x11 + x12) & M32; x6 ^= x11; x6 = ((x6 << 7) | (x6 >> 25)) & M32

            x2 = (x2 + x7) & M32; x13 ^= x2; x13 = ((x13 << 16) | (x13 >> 16)) & M32
            x8 = (x8 + x13) & M32; x7 ^= x8; x7 = ((x7 << 12) | (x7 >> 20)) & M32
            x2 = (x2 + x7) & M32; x13 ^= x2; x13 = ((x13 << 8) | (x13 >> 24)) & M32
            x8 = (x8 + x13) & M32; x7 ^= x8; x7 = ((x7 << 7) | (x7 >> 25)) & M32

            x3 = (x3 + x4) & M32; x14 ^= x3; x14 = ((x14 << 16) | (x14 >> 16)) & M32
            x9 = (x9 + x14) & M32; x4 ^= x9; x4 = ((x4 << 12) | (x4 >> 20)) & M32
            x3 = (x3 + x4) & M32; x14 ^= x3; x14 = ((x14 << 8) | (x14 >> 24)) & M32
            x9 = (x9 + x14) & M32; x4 ^= x9; x4 = ((x4 << 7) | (x4 >> 25)) & M32

        ks = pack16(
            (x0 + base[0]) & M32, (x1 + base[1]) & M32, (x2 + base[2]) & M32, (x3 + base[3]) & M32,
            (x4 + base[4]) & M32, (x5 + base[5]) & M32, (x6 + base[6]) & M32, (x7 + base[7]) & M32,
            (x8 + base[8]) & M32, (x9 + base[9]) & M32, (x10 + base[10]) & M32, (x11 + base[11]) & M32,
            (x12 + ctr) & M32, (x13 + base[13]) & M32, (x14 + base[14]) & M32, (x15 + base[15]) & M32,
        )
        ctr = (ctr + 1) & M32
        chunk_len = min(64, total - off)
        b_in = from_bytes(mv[off:off + chunk_len], "little")
        b_ks = from_bytes(ks[:chunk_len], "little")
        out[off:off + chunk_len] = (b_in ^ b_ks).to_bytes(chunk_len, "little")
        off += chunk_len

    return bytes(out)


def build_tkd_seal_dat(dex_blobs: List[bytes], pkg_name: str, orig_factory: str = "") -> bytes:
    """Compress (zlib level 6) and ChaCha20-encrypt all original DEX files into TKDS v1 container."""
    key = _derive_seal_key(pkg_name)
    master_nonce = os.urandom(12)
    meta_json = json.dumps({"factory": orig_factory or ""}, separators=(",", ":")).encode("utf-8")
    meta_nonce = bytearray(master_nonce)
    meta_nonce[11] ^= 0xFF
    meta_cipher = _chacha20_xor(key, bytes(meta_nonce), 1, meta_json)

    dex_count = len(dex_blobs)
    header_size = 32
    dir_size = dex_count * 16
    data_cursor = header_size + len(meta_cipher) + dir_size

    dir_entries = bytearray()
    encrypted_blocks: List[bytes] = []

    for idx, plain_dex in enumerate(dex_blobs):
        crc = zlib.crc32(plain_dex) & 0xFFFFFFFF
        comp = zlib.compress(plain_dex, level=6)
        nonce = bytearray(master_nonce)
        mix = idx + 1
        nonce[8] ^= mix & 0xFF
        nonce[9] ^= (mix >> 8) & 0xFF
        nonce[10] ^= (mix >> 16) & 0xFF
        nonce[11] ^= (mix >> 24) & 0xFF
        cipher = _chacha20_xor(key, bytes(nonce), 1, comp)
        dir_entries.extend(struct.pack("<4I", len(plain_dex), len(cipher), data_cursor, crc))
        encrypted_blocks.append(cipher)
        data_cursor += len(cipher)

    header = struct.pack(
        "<4sHHI12sII",
        b"TKDS",
        1,          # version = 1
        1,          # flags bit 0 = zlib compressed
        dex_count,
        master_nonce,
        len(meta_cipher),
        0,
    )
    return header + meta_cipher + bytes(dir_entries) + b"".join(encrypted_blocks)


def infer_fix_id_from_title(title: str) -> Optional[str]:
    """Map a finding title string (from cached JSON or live scan) to its canonical fix_id."""
    t = (title or "").lower()
    if "debuggable" in t:
        return "debuggable"
    if "debug certificate" in t or "debug signed" in t:
        return "debug_signed"
    if "cleartext http traffic allowed globally" in t or "usescleartexttraffic" in t:
        return "uses_cleartext_traffic"
    if "cleartext traffic allowed for" in t or "staging/target domains" in t:
        return "cleartext_domains"
    if "user-installed ca" in t or "user root ca" in t:
        return "trusts_user_certs"
    if "debug activity" in t or "moedebugger" in t:
        return "debug_activities"
    if "sensitive activities" in t or "unauthenticated access to sensitive" in t:
        return "sensitive_activities"
    if "weak cryptography" in t or "insecure cipher" in t or "blowfish" in t or "ecb" in t:
        return "weak_crypto"
    if "hardcoded secrets" in t or "tokens detected" in t:
        return "hardcoded_secrets"
    if "spring boot actuator" in t or "staging endpoints" in t:
        return "staging_endpoints"
    if "backup enabled" in t or "allowbackup" in t:
        return "allow_backup"
    if "exported components without permissions" in t:
        return "exported_components"
    if "dangerous permissions" in t:
        return "dangerous_permissions"
    if "anti-tamper" in t or "root, frida" in t or "missing root" in t:
        return "missing_anti_tamper"
    return None


def convert_aab_to_universal_apk(aab_path: str, output_dir: Optional[str] = None) -> str:
    """Convert an Android App Bundle (.aab) to a universal .apk using Google bundletool."""
    aab_abs = os.path.abspath(aab_path)
    if not os.path.isfile(aab_abs):
        raise FileNotFoundError(f"File .aab tidak ditemukan: {aab_abs}")

    out_dir = output_dir or os.path.dirname(aab_abs)
    os.makedirs(out_dir, exist_ok=True)

    # Locate java binary
    java_bin = shutil.which("java")
    for cand in sorted(glob.glob(os.path.expanduser("~/.jdks/*/bin/java")), reverse=True):
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            java_bin = cand
            break
    if not java_bin:
        raise RuntimeError("Java runtime tidak ditemukan untuk menjalankan bundletool.")

    # Locate bundletool
    if os.path.isfile(LOCAL_BUNDLETOOL_JAR):
        bt_cmd = [java_bin, "-jar", LOCAL_BUNDLETOOL_JAR]
    elif shutil.which("bundletool"):
        bt_cmd = [shutil.which("bundletool")]
    else:
        raise RuntimeError(
            "bundletool.jar belum terpasang di build/tools/bundletool.jar. "
            "Silakan upload file .apk atau pasang bundletool."
        )

    stem = os.path.splitext(os.path.basename(aab_abs))[0]
    tmp_apks = os.path.join(out_dir, f".{stem}_tmp.apks")
    universal_apk = os.path.join(out_dir, f"{stem}_universal.apk")

    try:
        cmd = bt_cmd + [
            "build-apks",
            f"--bundle={aab_abs}",
            f"--output={tmp_apks}",
            "--mode=universal",
            "--overwrite",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout or "").strip()[-600:]
            raise RuntimeError(f"bundletool gagal mengonversi .aab ke universal APK: {err_tail}")
        if not os.path.isfile(tmp_apks):
            raise RuntimeError("bundletool tidak menghasilkan arsip .apks.")

        with zipfile.ZipFile(tmp_apks, "r") as zf:
            if "universal.apk" not in zf.namelist():
                raise RuntimeError("universal.apk tidak ditemukan di dalam output .apks.")
            with zf.open("universal.apk") as src, open(universal_apk, "wb") as dst:
                shutil.copyfileobj(src, dst)
        return universal_apk
    finally:
        if os.path.isfile(tmp_apks):
            try:
                os.remove(tmp_apks)
            except Exception:
                pass


class ApkPatcher:
    def __init__(self, apk_path: str, output_dir: Optional[str] = None):
        self.apk_path = os.path.abspath(apk_path)
        if not os.path.isfile(self.apk_path):
            raise FileNotFoundError(f"APK file not found: {self.apk_path}")
        if self.apk_path.lower().endswith(".aab"):
            raise ValueError(
                "Automated binary patching currently supports .apk files. "
                "For .aab bundles, convert to APK via bundletool or download the AI Fix Pack."
            )
        if self.apk_path.lower().endswith(".ipa"):
            raise ValueError("Automated binary patching currently supports Android .apk files only.")
        self.output_dir = output_dir or os.path.dirname(self.apk_path)
        os.makedirs(self.output_dir, exist_ok=True)
        self.logs: List[str] = []

    def _log(self, level: str, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        self.logs.append(f"[{ts}] [{level}] {msg}")

    def _find_jdk_bin_dir(self) -> Optional[str]:
        java_path = shutil.which("java")
        if java_path:
            return os.path.dirname(java_path)
        candidates = []
        java_home = os.environ.get("JAVA_HOME")
        if java_home:
            candidates.append(os.path.join(java_home, "bin"))
        candidates.extend(sorted(glob.glob(os.path.expanduser("~/.jdks/*/bin")), reverse=True))
        candidates.extend([
            "/opt/android-studio/jbr/bin",
            "/usr/local/android-studio/jbr/bin",
            os.path.expanduser("~/android-studio/jbr/bin"),
        ])
        for c in candidates:
            if os.path.isfile(os.path.join(c, "java")):
                return c
        return None

    def _tool_env(self) -> Dict[str, str]:
        env = os.environ.copy()
        jdk_bin = self._find_jdk_bin_dir()
        if jdk_bin:
            env["JAVA_HOME"] = os.path.dirname(jdk_bin)
            env["PATH"] = jdk_bin + os.pathsep + env.get("PATH", "")
        return env

    def _find_jdk_tool(self, tool_name: str) -> str:
        found = shutil.which(tool_name)
        if found:
            return found
        jdk_bin = self._find_jdk_bin_dir()
        if jdk_bin:
            cand = os.path.join(jdk_bin, tool_name)
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        return tool_name

    def _find_sdk_build_tool(self, tool_name: str) -> str:
        sdk_candidates = [
            os.environ.get("ANDROID_HOME") or "",
            os.environ.get("ANDROID_SDK_ROOT") or "",
            os.path.expanduser("~/Android/Sdk"),
            os.path.expanduser("~/Android/SDK"),
        ]
        for sdk in sdk_candidates:
            if not sdk:
                continue
            bins = sorted(glob.glob(os.path.join(sdk, "build-tools", "*", tool_name)), reverse=True)
            for b in bins:
                if os.path.isfile(b) and os.access(b, os.X_OK):
                    return b
        return shutil.which(tool_name) or tool_name

    def _find_apktool_cmd(self) -> List[str]:
        apktool_bin = shutil.which("apktool")
        if apktool_bin:
            return [apktool_bin]
        if os.path.isfile(LOCAL_APKTOOL_JAR):
            return [self._find_jdk_tool("java"), "-jar", LOCAL_APKTOOL_JAR]
        return ["apktool"]

    def _ensure_release_keystore(self) -> str:
        """Create a persistent RSA-2048 release keystore if one does not exist."""
        os.makedirs(KEYSTORE_DIR, exist_ok=True)
        if os.path.isfile(KEYSTORE_PATH):
            return KEYSTORE_PATH
        self._log("INFO", "Generating ToolKitDev Enterprise Release Keystore (RSA 2048)...")
        cmd = [
            self._find_jdk_tool("keytool"),
            "-genkeypair",
            "-v",
            "-keystore", KEYSTORE_PATH,
            "-alias", KEYSTORE_ALIAS,
            "-keyalg", "RSA",
            "-keysize", "2048",
            "-validity", "10000",
            "-storepass", KEYSTORE_PASS,
            "-keypass", KEYSTORE_PASS,
            "-dname", "CN=ToolKitDev Enterprise Release, OU=AppSec Remediation, O=ToolKitDev, L=Jakarta, S=DKI, C=ID",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, env=self._tool_env())
        if proc.returncode != 0:
            raise RuntimeError(f"keytool failed: {proc.stderr or proc.stdout}")
        return KEYSTORE_PATH

    def _register_xml_namespaces(self, xml_path: str):
        """Parse and register all xmlns:* prefixes from an XML file to preserve them on write."""
        ET.register_namespace("android", ANDROID_NS)
        try:
            with open(xml_path, "r", encoding="utf-8", errors="ignore") as f:
                header = f.read(8192)
            for prefix, uri in re.findall(r'xmlns:([a-zA-Z0-9_\-]+)="([^"]+)"', header):
                ET.register_namespace(prefix, uri)
        except Exception:
            pass

    def _is_launcher_component(self, elem: ET.Element) -> bool:
        """Return True if an <activity> or <activity-alias> has MAIN/LAUNCHER intent-filter."""
        for ifilter in elem.findall("intent-filter"):
            has_main = any(
                a.get(f"{ANDROID_ATTR}name") == "android.intent.action.MAIN"
                for a in ifilter.findall("action")
            )
            has_launcher = any(
                c.get(f"{ANDROID_ATTR}name") == "android.intent.category.LAUNCHER"
                for c in ifilter.findall("category")
            )
            if has_main and has_launcher:
                return True
        return False

    def _patch_manifest(
        self,
        manifest_path: str,
        requested_fixes: Set[str],
        before_analysis: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        """Apply manifest-level fixes to decoded AndroidManifest.xml."""
        applied: List[Dict[str, Any]] = []
        if not os.path.isfile(manifest_path):
            self._log("WARN", "AndroidManifest.xml not found in decoded directory.")
            return applied

        self._register_xml_namespaces(manifest_path)
        tree = ET.parse(manifest_path)
        root = tree.getroot()
        app_elem = root.find("application")
        modified = False

        # 1. android:debuggable="false"
        if "debuggable" in requested_fixes and app_elem is not None:
            app_elem.set(f"{ANDROID_ATTR}debuggable", "false")
            modified = True
            applied.append({
                "fix_id": "debuggable",
                "status": "patched",
                "file": "AndroidManifest.xml",
                "detail": 'Set android:debuggable="false" on <application>',
            })
            self._log("PATCH", 'AndroidManifest.xml -> android:debuggable="false"')

        # 2. android:allowBackup="false"
        if "allow_backup" in requested_fixes and app_elem is not None:
            app_elem.set(f"{ANDROID_ATTR}allowBackup", "false")
            modified = True
            applied.append({
                "fix_id": "allow_backup",
                "status": "patched",
                "file": "AndroidManifest.xml",
                "detail": 'Set android:allowBackup="false" on <application>',
            })
            self._log("PATCH", 'AndroidManifest.xml -> android:allowBackup="false"')

        # 3. android:usesCleartextTraffic="false"
        if "uses_cleartext_traffic" in requested_fixes and app_elem is not None:
            app_elem.set(f"{ANDROID_ATTR}usesCleartextTraffic", "false")
            modified = True
            applied.append({
                "fix_id": "uses_cleartext_traffic",
                "status": "patched",
                "file": "AndroidManifest.xml",
                "detail": 'Set android:usesCleartextTraffic="false" on <application>',
            })
            self._log("PATCH", 'AndroidManifest.xml -> android:usesCleartextTraffic="false"')

        # 4. Exported Debug Activities
        if "debug_activities" in requested_fixes and app_elem is not None:
            detected_debug = set(
                (before_analysis.get("sensitive_components") or {}).get("debug_activities", [])
            )
            closed_debug: List[str] = []
            for act in app_elem.findall("activity") + app_elem.findall("activity-alias"):
                name = act.get(f"{ANDROID_ATTR}name", "")
                if not name or self._is_launcher_component(act):
                    continue
                if name in detected_debug or DEBUG_ACTIVITY_RE.search(name):
                    act.set(f"{ANDROID_ATTR}exported", "false")
                    for ifilter in list(act.findall("intent-filter")):
                        act.remove(ifilter)
                    closed_debug.append(name)
                    modified = True
            applied.append({
                "fix_id": "debug_activities",
                "status": "patched" if closed_debug else "no_change",
                "file": "AndroidManifest.xml",
                "detail": f"Closed {len(closed_debug)} debug activity(ies): {', '.join(closed_debug[:5])}"
                if closed_debug
                else "No exported debug activities found to close.",
                "items": closed_debug,
            })
            self._log("PATCH", f"Closed {len(closed_debug)} exported debug activity(ies)")

        # 5. Exported Sensitive Activities
        if "sensitive_activities" in requested_fixes and app_elem is not None:
            detected_sens = set(
                (before_analysis.get("sensitive_components") or {}).get("sensitive_activities", [])
            )
            closed_sens: List[str] = []
            for act in app_elem.findall("activity") + app_elem.findall("activity-alias"):
                name = act.get(f"{ANDROID_ATTR}name", "")
                if not name or self._is_launcher_component(act):
                    continue
                if name in detected_sens or SENSITIVE_ACTIVITY_RE.search(name):
                    if not act.get(f"{ANDROID_ATTR}permission"):
                        act.set(f"{ANDROID_ATTR}exported", "false")
                        for ifilter in list(act.findall("intent-filter")):
                            act.remove(ifilter)
                        closed_sens.append(name)
                        modified = True
            applied.append({
                "fix_id": "sensitive_activities",
                "status": "patched" if closed_sens else "no_change",
                "file": "AndroidManifest.xml",
                "detail": f"Protected {len(closed_sens)} sensitive activity(ies) with android:exported=\"false\": {', '.join(closed_sens[:5])}"
                if closed_sens
                else "No unprotected sensitive activities found.",
                "items": closed_sens,
            })
            self._log("PATCH", f"Closed {len(closed_sens)} sensitive activity(ies)")

        # 6. General Unprotected Exported Components (SDK-safe: never break Firebase/Google/AndroidX/Launcher)
        if "exported_components" in requested_fixes and app_elem is not None:
            safe_sdk_prefixes = (
                "androidx.",
                "android.support.",
                "com.google.",
                "com.firebase.",
                "com.android.",
                "com.facebook.",
                "io.flutter.",
            )
            closed_count = 0
            for tag in ("activity", "service", "receiver"):
                for comp in app_elem.findall(tag):
                    cname = comp.get(f"{ANDROID_ATTR}name", "")
                    if tag == "activity" and self._is_launcher_component(comp):
                        continue
                    if any(cname.startswith(pref) for pref in safe_sdk_prefixes):
                        continue
                    if comp.get(f"{ANDROID_ATTR}permission"):
                        continue
                    exp = comp.get(f"{ANDROID_ATTR}exported")
                    has_if = comp.find("intent-filter") is not None
                    if exp == "true" or (exp is None and has_if):
                        comp.set(f"{ANDROID_ATTR}exported", "false")
                        closed_count += 1
                        modified = True
            applied.append({
                "fix_id": "exported_components",
                "status": "patched" if closed_count else "no_change",
                "file": "AndroidManifest.xml",
                "detail": f'Hardened {closed_count} app exported component(s) to android:exported="false" (preserved Firebase/Google/AndroidX/Launcher components to prevent FC)',
            })
            self._log("PATCH", f"Hardened {closed_count} app exported component(s) (SDK-safe)")

        # 7. Prune Excess Dangerous Permissions (down to <= 5)
        if "dangerous_permissions" in requested_fixes:
            perm_elems = list(root.findall("uses-permission"))
            dangerous_elems = [
                el for el in perm_elems
                if el.get(f"{ANDROID_ATTR}name", "") in DANGEROUS_PERMISSIONS
            ]
            removed_perms: List[str] = []
            if len(dangerous_elems) > 5:
                to_remove_count = len(dangerous_elems) - 5
                # Sort by prune priority
                priority_map = {p: idx for idx, p in enumerate(PRUNE_PRIORITY_PERMISSIONS)}
                dangerous_elems.sort(
                    key=lambda el: priority_map.get(el.get(f"{ANDROID_ATTR}name", ""), 999)
                )
                for el in dangerous_elems[:to_remove_count]:
                    pname = el.get(f"{ANDROID_ATTR}name", "")
                    root.remove(el)
                    removed_perms.append(pname)
                    modified = True
            applied.append({
                "fix_id": "dangerous_permissions",
                "status": "patched" if removed_perms else "no_change",
                "file": "AndroidManifest.xml",
                "detail": f"Pruned {len(removed_perms)} excess dangerous permission(s) to meet <=5 threshold: {', '.join(removed_perms[:6])}"
                if removed_perms
                else "Dangerous permission count is already within safe threshold (<=5).",
                "items": removed_perms,
            })
            self._log("PATCH", f"Pruned {len(removed_perms)} excess dangerous permission(s)")

        if modified:
            tree.write(manifest_path, encoding="utf-8", xml_declaration=True)

        return applied

    def _patch_network_security_config(
        self,
        decode_dir: str,
        requested_fixes: Set[str],
    ) -> List[Dict[str, Any]]:
        """Patch res/xml/*network_security*.xml to enforce HTTPS and remove user CA trust."""
        applied: List[Dict[str, Any]] = []
        xml_dir = os.path.join(decode_dir, "res", "xml")
        target_files: List[str] = []

        if os.path.isdir(xml_dir):
            for fname in os.listdir(xml_dir):
                if not fname.endswith(".xml"):
                    continue
                fpath = os.path.join(xml_dir, fname)
                try:
                    with open(fpath, "r", encoding="utf-8", errors="ignore") as fp:
                        content = fp.read()
                    if "network-security-config" in content or "domain-config" in content:
                        target_files.append(fpath)
                except Exception:
                    pass

        if not target_files:
            # Create a hardened network_security_config.xml if none existed
            os.makedirs(xml_dir, exist_ok=True)
            default_cfg = os.path.join(xml_dir, "network_security_config.xml")
            with open(default_cfg, "w", encoding="utf-8") as fp:
                fp.write(
                    '<?xml version="1.0" encoding="utf-8"?>\n'
                    '<network-security-config>\n'
                    '    <base-config cleartextTrafficPermitted="false">\n'
                    '        <trust-anchors>\n'
                    '            <certificates src="system" />\n'
                    '        </trust-anchors>\n'
                    '    </base-config>\n'
                    '</network-security-config>\n'
                )
            target_files.append(default_cfg)
            self._log("PATCH", "Created hardened res/xml/network_security_config.xml")

        for fpath in target_files:
            rel_path = os.path.relpath(fpath, decode_dir)
            try:
                tree = ET.parse(fpath)
                root = tree.getroot()
                changed = False

                if "cleartext_domains" in requested_fixes:
                    domains_hardened: List[str] = []
                    # Remove <domain-config cleartextTrafficPermitted="true"> blocks (staging/cleartext overrides)
                    for parent in list(root.iter()):
                        for child in list(parent):
                            ctag = child.tag.split("}")[-1]
                            if ctag == "domain-config" and child.get("cleartextTrafficPermitted", "").lower() == "true":
                                for d in child.findall("domain"):
                                    if d.text:
                                        domains_hardened.append(d.text.strip())
                                parent.remove(child)
                                changed = True
                    # Enforce cleartextTrafficPermitted="false" on any remaining base-config or domain-config
                    for cfg in root.iter():
                        tag = cfg.tag.split("}")[-1]
                        if tag in ("base-config", "domain-config"):
                            if cfg.get("cleartextTrafficPermitted", "").lower() == "true":
                                cfg.set("cleartextTrafficPermitted", "false")
                                changed = True
                    # Ensure base-config exists with cleartextTrafficPermitted="false"
                    base_cfg = root.find("base-config")
                    if base_cfg is None:
                        base_cfg = ET.SubElement(root, "base-config", {"cleartextTrafficPermitted": "false"})
                        ta = ET.SubElement(base_cfg, "trust-anchors")
                        ET.SubElement(ta, "certificates", {"src": "system"})
                        changed = True
                    else:
                        base_cfg.set("cleartextTrafficPermitted", "false")
                        changed = True

                    applied.append({
                        "fix_id": "cleartext_domains",
                        "status": "patched",
                        "file": rel_path,
                        "detail": f'Removed cleartext <domain-config> overrides for {len(domains_hardened)} domain(s) ({", ".join(domains_hardened[:5])}) and enforced <base-config cleartextTrafficPermitted="false">.'
                        if domains_hardened
                        else 'Enforced <base-config cleartextTrafficPermitted="false">.',
                        "items": domains_hardened,
                    })
                    self._log("PATCH", f'{rel_path} -> removed cleartext overrides ({len(domains_hardened)} domains) & enforced HTTPS-only base-config')

                if "trusts_user_certs" in requested_fixes:
                    removed_user_certs = 0
                    # Remove any <certificates src="user"/> elements
                    for parent in root.iter():
                        for child in list(parent):
                            ctag = child.tag.split("}")[-1]
                            if ctag == "certificates" and child.get("src", "").lower() == "user":
                                parent.remove(child)
                                removed_user_certs += 1
                                changed = True
                    # Also remove <debug-overrides> if it only existed to trust user certs
                    for dbg in list(root.findall("debug-overrides")):
                        root.remove(dbg)
                        changed = True
                    applied.append({
                        "fix_id": "trusts_user_certs",
                        "status": "patched" if removed_user_certs else "no_change",
                        "file": rel_path,
                        "detail": f'Removed {removed_user_certs} <certificates src="user"/> trust anchor(s).',
                    })
                    self._log("PATCH", f"{rel_path} -> removed {removed_user_certs} user CA trust anchor(s)")

                if changed:
                    tree.write(fpath, encoding="utf-8", xml_declaration=True)
            except Exception as e:
                self._log("WARN", f"Failed XML parse on {rel_path}, applying regex fallback: {e}")
                with open(fpath, "r", encoding="utf-8", errors="ignore") as fp:
                    txt = fp.read()
                if "cleartext_domains" in requested_fixes:
                    txt = re.sub(
                        r'cleartextTrafficPermitted\s*=\s*"true"',
                        'cleartextTrafficPermitted="false"',
                        txt,
                        flags=re.IGNORECASE,
                    )
                if "trusts_user_certs" in requested_fixes:
                    txt = re.sub(
                        r'<certificates[^>]*src\s*=\s*"user"[^>]*/?>',
                        "",
                        txt,
                        flags=re.IGNORECASE,
                    )
                with open(fpath, "w", encoding="utf-8") as fp:
                    fp.write(txt)

        return applied

    def _patch_smali_and_resources(
        self,
        decode_dir: str,
        requested_fixes: Set[str],
    ) -> List[Dict[str, Any]]:
        """Patch smali bytecode & resources/assets for weak crypto, hardcoded secrets, and staging endpoints."""
        applied: List[Dict[str, Any]] = []

        # 1. Weak Cryptography (Blowfish / ECB / DES / RC4 -> AES/GCM/NoPadding)
        if "weak_crypto" in requested_fixes:
            patched_files: List[str] = []
            replacements_count = 0

            crypto_subs = [
                (re.compile(r'"(?:AES|DES|DESede|Blowfish)/ECB/[^"]*"', re.IGNORECASE), '"AES/GCM/NoPadding"'),
                (re.compile(r'"(?:DES|DESede|RC4|ARCFOUR)(?:/[^"]*)?"', re.IGNORECASE), '"AES/GCM/NoPadding"'),
                (re.compile(r'"Blowfish(?:/[^"]*)?"', re.IGNORECASE), '"AES"'),
            ]

            for entry in sorted(os.listdir(decode_dir)):
                if not entry.startswith("smali"):
                    continue
                smali_root = os.path.join(decode_dir, entry)
                if not os.path.isdir(smali_root):
                    continue
                for dirpath, _, filenames in os.walk(smali_root):
                    for fn in filenames:
                        if not fn.endswith(".smali"):
                            continue
                        fpath = os.path.join(dirpath, fn)
                        try:
                            with open(fpath, "r", encoding="utf-8", errors="ignore") as fp:
                                content = fp.read()
                            # Fast pre-check before running regexes
                            if not any(tok in content for tok in ("Blowfish", "blowfish", "/ECB", "/ecb", '"DES', '"RC4', '"ARCFOUR')):
                                continue
                            new_content = content
                            file_hits = 0
                            for rx, repl in crypto_subs:
                                new_content, n = rx.subn(repl, new_content)
                                file_hits += n
                            if file_hits > 0:
                                with open(fpath, "w", encoding="utf-8") as fp:
                                    fp.write(new_content)
                                replacements_count += file_hits
                                patched_files.append(os.path.relpath(fpath, decode_dir))
                        except Exception:
                            pass

            applied.append({
                "fix_id": "weak_crypto",
                "status": "patched" if replacements_count > 0 else "no_change",
                "file": f"{len(patched_files)} smali file(s)",
                "detail": f"Replaced {replacements_count} insecure cipher literal(s) (Blowfish/ECB/DES/RC4 -> AES/GCM) across {len(patched_files)} smali file(s). Note: verify backend cipher compatibility in QA.",
                "items": patched_files[:10],
            })
            self._log("PATCH", f"Upgraded {replacements_count} weak crypto literal(s) in {len(patched_files)} smali file(s)")

        # 2. Hardcoded Secrets / Tokens Redaction
        if "hardcoded_secrets" in requested_fixes:
            redacted_count = 0
            redacted_files: List[str] = []
            text_exts = (".smali", ".xml", ".json", ".properties", ".txt", ".js", ".cfg", ".conf", ".yaml", ".yml")

            scan_dirs = [
                os.path.join(decode_dir, d)
                for d in os.listdir(decode_dir)
                if d.startswith("smali") or d in ("res", "assets")
            ]

            for sdir in scan_dirs:
                if not os.path.isdir(sdir):
                    continue
                for dirpath, _, filenames in os.walk(sdir):
                    for fn in filenames:
                        if not fn.lower().endswith(text_exts):
                            continue
                        fpath = os.path.join(dirpath, fn)
                        try:
                            with open(fpath, "rb") as fp:
                                raw = fp.read()
                            # Quick pre-filter
                            if not any(marker in raw for marker in (
                                b"AIza", b"GOCSPX-", b"AKIA", b"ghp_", b"gho_", b"ghu_", b"ghs_",
                                b"xox", b"sk_live_", b"rk_live_", b"SG.", b"firebaseio.com",
                                b"PRIVATE KEY", b"eyJ", b"secret_key", b"client_secret", b"jwt_secret", b"encryption_key"
                            )):
                                continue
                            new_raw = raw
                            file_hits = 0
                            for _, pat in SECRET_PATTERNS:
                                new_raw, n = pat.subn(b"REDACTED_BY_TOOLKITDEV", new_raw)
                                file_hits += n
                            if file_hits > 0:
                                with open(fpath, "wb") as fp:
                                    fp.write(new_raw)
                                redacted_count += file_hits
                                redacted_files.append(os.path.relpath(fpath, decode_dir))
                        except Exception:
                            pass

            applied.append({
                "fix_id": "hardcoded_secrets",
                "status": "patched" if redacted_count > 0 else "no_change",
                "file": f"{len(redacted_files)} file(s)",
                "detail": f"Redacted {redacted_count} hardcoded secret/token occurrence(s) across {len(redacted_files)} file(s). Remember to rotate exposed keys & inject via secure backend/CI.",
                "items": redacted_files[:10],
            })
            self._log("PATCH", f"Redacted {redacted_count} hardcoded secret(s) in {len(redacted_files)} file(s)")

        # 3. Staging / Actuator Endpoints Neutralization
        if "staging_endpoints" in requested_fixes:
            neutralized_count = 0
            neutralized_files: List[str] = []
            actuator_rx = re.compile(rb"https?://[a-zA-Z0-9_\-\.]+(?::[0-9]+)?/actuator(?:/[a-zA-Z0-9_\-]+)?", re.IGNORECASE)
            staging_rx = re.compile(rb"https?://(?:[a-zA-Z0-9_\-]+\.)*(?:staging|stg|uat|dev|sandbox|internal)\.[a-zA-Z0-9_\-\.]+", re.IGNORECASE)

            scan_dirs = [
                os.path.join(decode_dir, d)
                for d in os.listdir(decode_dir)
                if d.startswith("smali") or d in ("res", "assets")
            ]
            for sdir in scan_dirs:
                if not os.path.isdir(sdir):
                    continue
                for dirpath, _, filenames in os.walk(sdir):
                    for fn in filenames:
                        if not fn.endswith((".smali", ".xml", ".json", ".properties")):
                            continue
                        fpath = os.path.join(dirpath, fn)
                        try:
                            with open(fpath, "rb") as fp:
                                raw = fp.read()
                            if b"http" not in raw:
                                continue
                            new_raw, n1 = actuator_rx.subn(b"https://blocked-actuator.invalid", raw)
                            new_raw, n2 = staging_rx.subn(b"https://blocked-staging.invalid", new_raw)
                            if (n1 + n2) > 0:
                                with open(fpath, "wb") as fp:
                                    fp.write(new_raw)
                                neutralized_count += n1 + n2
                                neutralized_files.append(os.path.relpath(fpath, decode_dir))
                        except Exception:
                            pass

            applied.append({
                "fix_id": "staging_endpoints",
                "status": "patched" if neutralized_count > 0 else "no_change",
                "file": f"{len(neutralized_files)} file(s)",
                "detail": f"Neutralized {neutralized_count} staging/actuator URL(s) across {len(neutralized_files)} file(s).",
                "items": neutralized_files[:10],
            })
            self._log("PATCH", f"Neutralized {neutralized_count} staging/actuator endpoint(s)")

        return applied

    def _find_best_zipalign(self) -> Tuple[str, bool]:
        """Return (zipalign_binary_path, supports_16kb_flag)."""
        sdk_candidates = [
            os.environ.get("ANDROID_HOME") or "",
            os.environ.get("ANDROID_SDK_ROOT") or "",
            os.path.expanduser("~/Android/Sdk"),
            os.path.expanduser("~/Android/SDK"),
        ]
        for sdk in sdk_candidates:
            if not sdk:
                continue
            bins = sorted(glob.glob(os.path.join(sdk, "build-tools", "*", "zipalign")), reverse=True)
            for b in bins:
                if os.path.isfile(b) and os.access(b, os.X_OK):
                    # build-tools 35+ supports -P 16 (16KB page alignment for Android 15+)
                    ver_dir = os.path.basename(os.path.dirname(b))
                    major = 0
                    try:
                        major = int(ver_dir.split(".")[0])
                    except Exception:
                        pass
                    return b, major >= 35
        return "zipalign", False

    def _ensure_uncompressed_so_and_strip_meta(self, src_apk: str, dst_apk: str, strip_meta: bool = True) -> int:
        """
        Repack APK ensuring all lib/*/*.so entries are stored uncompressed (ZIP_STORED)
        as required by android:extractNativeLibs="false", while optionally stripping build metadata.
        """
        stripped_count = 0
        seen_entries: Set[str] = set()
        with zipfile.ZipFile(src_apk, "r") as zin, zipfile.ZipFile(dst_apk, "w") as zout:
            for item in zin.infolist():
                name = item.filename
                data = zin.read(name)
                if strip_meta:
                    is_root_version_prop = (
                        "/" not in name
                        and name.endswith(".properties")
                        and len(data) < 512
                        and b"version=" in data
                    )
                    is_leak_meta = (
                        (name.startswith("META-INF/") and name.endswith(".version"))
                        or name.startswith("META-INF/com/android/build/")
                        or name in ("kotlin-tooling-metadata.json", "DebugProbesKt.bin")
                        or ("/" not in name and name.endswith(".proto"))
                        or is_root_version_prop
                    )
                    if is_leak_meta:
                        stripped_count += 1
                        continue
                ctype = zipfile.ZIP_STORED if name.endswith(".so") else item.compress_type
                zi = zipfile.ZipInfo(filename=name, date_time=item.date_time)
                zi.compress_type = ctype
                zi.external_attr = item.external_attr
                zout.writestr(zi, data, compress_type=ctype)
                seen_entries.add(name)

            # Guarantee any newly injected Zero-Touch classes{N+1}.dex is present in the output APK
            extra_dex = getattr(self, "_injected_raw_dex", None)
            if extra_dex:
                dex_entry_name, dex_src_path = extra_dex
                if dex_entry_name not in seen_entries and os.path.isfile(dex_src_path):
                    with open(dex_src_path, "rb") as dfp:
                        dex_bytes = dfp.read()
                    zi = zipfile.ZipInfo(filename=dex_entry_name, date_time=(2025, 1, 1, 0, 0, 0))
                    zi.compress_type = zipfile.ZIP_DEFLATED
                    zout.writestr(zi, dex_bytes, compress_type=zipfile.ZIP_DEFLATED)
        return stripped_count

    def _apply_app_sealing_to_apk(self, src_apk: str, dst_apk: str, seal_cfg: Dict[str, Any]) -> Dict[str, Any]:
        """
        Pack all host classes*.dex into encrypted assets/tkd_seal.dat (ZIP_STORED for zero-copy mmap)
        and replace APK DEX entries with only the tiny stub guard.dex (~50 KB).
        Preserves existing assets/tkd_seal.dat if re-patching an already-sealed APK.
        """
        already_sealed = bool(seal_cfg.get("already_sealed"))
        pkg_name = str(seal_cfg.get("package") or "")
        orig_factory = str(seal_cfg.get("orig_factory") or "")
        extra_dex_name = (getattr(self, "_injected_raw_dex", None) or (None, None))[0]

        with open(RUNTIME_GUARD_PREBUILT_DEX, "rb") as gfp:
            stub_dex_bytes = gfp.read()

        dex_re = re.compile(r"^classes(\d*)\.dex$")
        with zipfile.ZipFile(src_apk, "r") as zin:
            all_items = zin.infolist()
            has_existing_seal = any(it.filename == "assets/tkd_seal.dat" for it in all_items)

            dex_entries: List[Tuple[int, str, bytes]] = []
            if not (already_sealed and has_existing_seal):
                for it in all_items:
                    m = dex_re.match(it.filename)
                    if not m:
                        continue
                    idx = 1 if m.group(1) == "" else int(m.group(1))
                    raw_dex = zin.read(it.filename)
                    # Skip standalone RuntimeGuard DEX if it was injected alongside original DEXs
                    if extra_dex_name and it.filename == extra_dex_name:
                        continue
                    if (
                        len(raw_dex) < 250_000
                        and b"Lcom/toolkitdev/security/SealAppComponentFactory;" in raw_dex
                        and b"Lcom/toolkitdev/security/RuntimeGuard;" in raw_dex
                    ):
                        continue
                    dex_entries.append((idx, it.filename, raw_dex))

            dex_entries.sort(key=lambda x: x[0])

            if dex_entries:
                orig_blobs = [b for _, _, b in dex_entries]
                total_orig_bytes = sum(len(b) for b in orig_blobs)
                seal_bytes = build_tkd_seal_dat(orig_blobs, pkg_name, orig_factory)
                sealed_count = len(orig_blobs)
                reused_existing = False
            elif has_existing_seal:
                seal_bytes = zin.read("assets/tkd_seal.dat")
                total_orig_bytes = len(seal_bytes)
                sealed_count = 0
                reused_existing = True
            else:
                # Nothing to seal; copy unmodified
                shutil.copy2(src_apk, dst_apk)
                return {"sealed": False}

            with zipfile.ZipFile(dst_apk, "w") as zout:
                for it in all_items:
                    name = it.filename
                    if dex_re.match(name):
                        continue
                    if name == "assets/tkd_seal.dat":
                        continue
                    # Drop stale ART baseline profiles referencing old plaintext DEX checksums
                    if name.startswith("assets/dexopt/baseline.prof"):
                        continue
                    data = zin.read(name)
                    ctype = zipfile.ZIP_STORED if name.endswith(".so") else it.compress_type
                    zi = zipfile.ZipInfo(filename=name, date_time=it.date_time)
                    zi.compress_type = ctype
                    zi.external_attr = it.external_attr
                    zout.writestr(zi, data, compress_type=ctype)

                # Write tiny stub classes.dex (RuntimeGuard + SealAppComponentFactory only)
                zi_dex = zipfile.ZipInfo(filename="classes.dex", date_time=(2025, 1, 1, 0, 0, 0))
                zi_dex.compress_type = zipfile.ZIP_DEFLATED
                zout.writestr(zi_dex, stub_dex_bytes, compress_type=zipfile.ZIP_DEFLATED)

                # Write encrypted DEX vault as ZIP_STORED (zero-copy mmap in libtkdguard.so!)
                zi_seal = zipfile.ZipInfo(filename="assets/tkd_seal.dat", date_time=(2025, 1, 1, 0, 0, 0))
                zi_seal.compress_type = zipfile.ZIP_STORED
                zout.writestr(zi_seal, seal_bytes, compress_type=zipfile.ZIP_STORED)

        return {
            "sealed": True,
            "reused_existing": reused_existing,
            "dex_count": sealed_count,
            "orig_bytes": total_orig_bytes,
            "seal_bytes": len(seal_bytes),
            "stub_bytes": len(stub_dex_bytes),
        }

    def _inject_runtime_guard(
        self,
        decode_dir: str,
        manifest_path: str,
        guard_config: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Inject RuntimeGuard v2 (Native C/C++ raw-syscall libtkdguard.so + Hardware TEE Key
        Attestation + Anti-USB Debugging/DevOptsHide + Anti-LSPosed/Zygisk/Shamiko/Frida +
        Hard Transaction Lockout) into a dedicated DEX-safe smali directory and hook
        RuntimeGuard.install(this) into BOTH Application.onCreate() and Launcher Activity.onCreate().
        """
        applied: List[Dict[str, Any]] = []
        self._injected_raw_dex = None
        self._seal_config = None
        guard_payload_pre = build_guard_config_payload(guard_config)
        want_app_sealing = bool(guard_payload_pre.get("app_sealing", True)) and os.path.isfile(RUNTIME_GUARD_PREBUILT_DEX)

        # 1. Detect Zero-Touch Raw-DEX mode (apktool d -s) vs Full-Smali mode
        existing_smali = [
            d for d in os.listdir(decode_dir)
            if d == "smali" or re.match(r"^smali_classes\d+$", d)
        ]
        raw_dex_files = [
            f for f in os.listdir(decode_dir)
            if f == "classes.dex" or re.match(r"^classes\d+\.dex$", f)
        ]
        injected_smali_files: List[str] = []

        if not existing_smali and raw_dex_files and os.path.isfile(RUNTIME_GUARD_PREBUILT_DEX):
            # ZERO-TOUCH ORIGINAL DEX MODE:
            # Keep every original R8-optimized classes*.dex 100% bit-identical (preserves CRC32 for
            # Android ART Baseline Profiles in assets/dexopt/baseline.prof and avoids +15% DEX bloat!).
            max_dex_idx = 1
            reuse_idx = None
            for df in sorted(raw_dex_files):
                idx = 1 if df == "classes.dex" else int(re.match(r"^classes(\d+)\.dex$", df).group(1))
                max_dex_idx = max(max_dex_idx, idx)
                try:
                    with open(os.path.join(decode_dir, df), "rb") as chk:
                        if b"Lcom/toolkitdev/security/RuntimeGuard;" in chk.read():
                            reuse_idx = idx
                except Exception:
                    pass
            target_dex_idx = reuse_idx if reuse_idx is not None else (max_dex_idx + 1)
            target_dex_name = "classes.dex" if target_dex_idx == 1 else f"classes{target_dex_idx}.dex"
            target_dex_abs = os.path.join(decode_dir, target_dex_name)
            shutil.copy2(RUNTIME_GUARD_PREBUILT_DEX, target_dex_abs)
            self._injected_raw_dex = (target_dex_name, target_dex_abs)
            guard_pkg_rel = f"{target_dex_name} (Zero-Touch Standalone DEX)"
            injected_smali_files = [target_dex_name]
            self._log(
                "PATCH",
                f"Injected Zero-Touch Standalone {target_dex_name} ({os.path.getsize(target_dex_abs) // 1024} KB) — "
                f"all {len(raw_dex_files)} original R8 DEX file(s) & Baseline Profiles kept 100% untouched!",
            )
        else:
            max_idx = 1
            for d in existing_smali:
                m = re.match(r"^smali_classes(\d+)$", d)
                if m:
                    max_idx = max(max_idx, int(m.group(1)))

            if len(existing_smali) > 1:
                target_smali_root = f"smali_classes{max_idx + 1}"
            else:
                target_smali_root = "smali"

            guard_pkg_rel = os.path.join(target_smali_root, "com", "toolkitdev", "security")
            guard_pkg_abs = os.path.join(decode_dir, guard_pkg_rel)
            os.makedirs(guard_pkg_abs, exist_ok=True)

            # 1a. Copy prebuilt javac+d8-verified Smali classes (preferred), or fallback to inline smali
            prebuilt_smali_src = os.path.join(RUNTIME_GUARD_PREBUILT_SMALI, "com", "toolkitdev", "security")
            if os.path.isdir(prebuilt_smali_src):
                for fname in sorted(os.listdir(prebuilt_smali_src)):
                    if fname.endswith(".smali"):
                        shutil.copy2(
                            os.path.join(prebuilt_smali_src, fname),
                            os.path.join(guard_pkg_abs, fname),
                        )
                        injected_smali_files.append(fname)
                self._log(
                    "PATCH",
                    f"Injected RuntimeGuard v3 ({len(injected_smali_files)} verified Smali classes) into {guard_pkg_rel}",
                )
            else:
                with open(os.path.join(guard_pkg_abs, "RuntimeGuard.smali"), "w", encoding="utf-8") as fp:
                    fp.write(RUNTIME_GUARD_SMALI)
                with open(os.path.join(guard_pkg_abs, "RuntimeGuard$ExitListener.smali"), "w", encoding="utf-8") as fp:
                    fp.write(RUNTIME_GUARD_EXIT_LISTENER_SMALI)
                with open(os.path.join(guard_pkg_abs, "RuntimeGuard$GuardCallbacks.smali"), "w", encoding="utf-8") as fp:
                    fp.write(RUNTIME_GUARD_CALLBACKS_SMALI)
                injected_smali_files = ["RuntimeGuard.smali", "RuntimeGuard$ExitListener.smali", "RuntimeGuard$GuardCallbacks.smali"]
                self._log("PATCH", f"Injected fallback RuntimeGuard smali into {guard_pkg_rel}")

        # 1b. Inject multi-ABI Native C/C++ raw-syscall library (libtkdguard.so)
        #     CRITICAL: If target APK already has lib/<abi>, inject ONLY into those existing ABIs
        #     so we never break 32-bit-only APKs by introducing a mismatched 64-bit ABI folder.
        injected_abis: List[str] = []
        if os.path.isdir(RUNTIME_GUARD_PREBUILT_LIB):
            available_prebuilt_abis = [
                abi for abi in ("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
                if os.path.isfile(os.path.join(RUNTIME_GUARD_PREBUILT_LIB, abi, "libtkdguard.so"))
            ]
            target_lib_root = os.path.join(decode_dir, "lib")
            if os.path.isdir(target_lib_root):
                existing_abis = [
                    d for d in sorted(os.listdir(target_lib_root))
                    if os.path.isdir(os.path.join(target_lib_root, d))
                ]
            else:
                existing_abis = []

            target_abis = [a for a in existing_abis if a in available_prebuilt_abis] if existing_abis else available_prebuilt_abis
            for abi in target_abis:
                dst_abi_dir = os.path.join(target_lib_root, abi)
                os.makedirs(dst_abi_dir, exist_ok=True)
                shutil.copy2(
                    os.path.join(RUNTIME_GUARD_PREBUILT_LIB, abi, "libtkdguard.so"),
                    os.path.join(dst_abi_dir, "libtkdguard.so"),
                )
                injected_abis.append(abi)

            if injected_abis:
                self._log(
                    "PATCH",
                    f"Injected Native Raw-Syscall Guard libtkdguard.so for ABIs: {', '.join(injected_abis)}",
                )
                # Ensure apktool.yml does not compress .so files
                apktool_yml = os.path.join(decode_dir, "apktool.yml")
                if os.path.isfile(apktool_yml):
                    try:
                        with open(apktool_yml, "r", encoding="utf-8", errors="ignore") as fp:
                            yml_txt = fp.read()
                        if "doNotCompress:" in yml_txt and "\n- so\n" not in yml_txt:
                            yml_txt = yml_txt.replace("doNotCompress:\n", "doNotCompress:\n- so\n", 1)
                            with open(apktool_yml, "w", encoding="utf-8") as fp:
                                fp.write(yml_txt)
                    except Exception:
                        pass

        # 2. Add expanded <queries> for Root/Magisk/KernelSU/APatch/LSPosed/DevOptsHide/HMA visibility
        #    on Android 11-15, and hook RuntimeGuard.install(this) into BOTH Application.onCreate()
        #    AND Launcher Activity.onCreate() for defense-in-depth.
        hooked_targets: List[str] = []
        if os.path.isfile(manifest_path):
            try:
                self._register_xml_namespaces(manifest_path)
                tree = ET.parse(manifest_path)
                root = tree.getroot()
                pkg = root.get("package", "")
                app_elem = root.find("application")

                queries_elem = root.find("queries")
                if queries_elem is None:
                    queries_elem = ET.SubElement(root, "queries")
                existing_qpkgs = {
                    p.get(f"{ANDROID_ATTR}name", "")
                    for p in queries_elem.findall("package")
                }
                root_pkgs = [
                    "com.topjohnwu.magisk",
                    "io.github.vvb2060.magisk",
                    "io.github.huskydg.magisk",
                    "com.topjohnwu.magisk.alpha",
                    "me.weishu.kernelsu",
                    "com.rifsxd.ksunext",
                    "com.sukisu.ultra",
                    "io.github.a13e300.ksuwebui",
                    "me.bmax.apatch",
                    "org.lsposed.manager",
                    "io.github.lsposed.manager",
                    "org.meowcat.edxposed.manager",
                    "de.robv.android.xposed.installer",
                    "com.solohsu.android.edxp.manager",
                    "net.accelf.devoptshide",
                    "com.accelforce.devoptshide",
                    "com.tsng.hidemyapplist",
                    "com.google.android.hmal",
                    "icu.nullptr.hidemyapplist",
                    "io.github.chankyin.bootloaderspoofer",
                    "eu.chainfire.supersu",
                    "com.koushikdutta.superuser",
                    "com.noshufou.android.su",
                    "com.thirdparty.superuser",
                    "ru.aaaaaccg.installer",
                    "com.chelpus.lackypatch",
                    "com.dimonvideo.luckypatcher",
                    "net.jolivier.cert.Importer",
                ]
                q_added = 0
                for rpkg in root_pkgs:
                    if rpkg not in existing_qpkgs:
                        ET.SubElement(queries_elem, "package", {f"{ANDROID_ATTR}name": rpkg})
                        q_added += 1
                manifest_dirty = q_added > 0

                # Register Zero-Touch ContentProvider auto-initializer (runs automatically without touching original DEX)
                if app_elem is not None:
                    prov_cls = "com.toolkitdev.security.RuntimeGuardInitProvider"
                    has_prov = any(
                        p.get(f"{ANDROID_ATTR}name", "") == prov_cls
                        for p in app_elem.findall("provider")
                    )
                    if not has_prov:
                        auth_base = pkg if pkg else "com.toolkitdev.app"
                        ET.SubElement(
                            app_elem,
                            "provider",
                            {
                                f"{ANDROID_ATTR}name": prov_cls,
                                f"{ANDROID_ATTR}authorities": f"{auth_base}.tkdguard.init",
                                f"{ANDROID_ATTR}exported": "false",
                                f"{ANDROID_ATTR}initOrder": "2147483647",
                            },
                        )
                        manifest_dirty = True
                        hooked_targets.append(f"{prov_cls} (Manifest auto-init)")
                        self._log("PATCH", f"Registered Zero-Touch {prov_cls} in AndroidManifest.xml")
                    else:
                        hooked_targets.append(f"{prov_cls} [already registered]")

                    # AppSealing: install SealAppComponentFactory in AndroidManifest.xml (API 28+)
                    if want_app_sealing:
                        seal_factory_cls = "com.toolkitdev.security.SealAppComponentFactory"
                        orig_factory = app_elem.get(f"{ANDROID_ATTR}appComponentFactory", "")
                        already_sealed = os.path.isfile(os.path.join(decode_dir, "assets", "tkd_seal.dat"))
                        if orig_factory != seal_factory_cls:
                            app_elem.set(f"{ANDROID_ATTR}appComponentFactory", seal_factory_cls)
                            manifest_dirty = True
                        self._seal_config = {
                            "enabled": True,
                            "already_sealed": already_sealed,
                            "package": pkg,
                            "orig_factory": "" if orig_factory == seal_factory_cls else orig_factory,
                        }
                        hooked_targets.append(f"{seal_factory_cls} (AppSealing DEX Vault)")
                        self._log(
                            "PATCH",
                            f"Configured AppSealing entry {seal_factory_cls} (delegates to: {orig_factory or 'default'})",
                        )

                if manifest_dirty:
                    tree.write(manifest_path, encoding="utf-8", xml_declaration=True)
                if q_added:
                    self._log("PATCH", f"Added {q_added} <queries> root/hide/LSPosed/DevOptsHide package entries in AndroidManifest.xml")

                candidates: List[str] = []
                if app_elem is not None:
                    app_name = app_elem.get(f"{ANDROID_ATTR}name", "")
                    if app_name:
                        candidates.append(app_name)
                    for act in app_elem.findall("activity"):
                        if self._is_launcher_component(act):
                            aname = act.get(f"{ANDROID_ATTR}name", "")
                            if aname and aname not in candidates:
                                candidates.append(aname)
                    for alias in app_elem.findall("activity-alias"):
                        if self._is_launcher_component(alias):
                            tname = alias.get(f"{ANDROID_ATTR}targetActivity", "")
                            if tname and tname not in candidates:
                                candidates.append(tname)

                # Use invoke-static/range {p0 .. p0} (3rc format, 16-bit reg index) so it works
                # even when onCreate() has >= 16 locals (where p0 maps to v16+, e.g. v30).
                hook_line = "    invoke-static/range {p0 .. p0}, Lcom/toolkitdev/security/RuntimeGuard;->install(Landroid/content/Context;)V\n"
                for cname in candidates:
                    if cname.startswith(".") and pkg:
                        fqcn = pkg + cname
                    elif "." not in cname and pkg:
                        fqcn = f"{pkg}.{cname}"
                    else:
                        fqcn = cname
                    rel_smali = fqcn.replace(".", os.sep) + ".smali"

                    for sdir in sorted(existing_smali):
                        candidate_path = os.path.join(decode_dir, sdir, rel_smali)
                        if not os.path.isfile(candidate_path):
                            continue
                        with open(candidate_path, "r", encoding="utf-8", errors="ignore") as fp:
                            content = fp.read()
                        if "Lcom/toolkitdev/security/RuntimeGuard;->install(" in content:
                            hooked_targets.append(f"{fqcn}.onCreate() [already hooked]")
                            break

                        # Inject right after invoke-super / invoke-super/range ...->onCreate(...)V
                        super_re = re.compile(
                            r"(\.method\s+[^\n]*\bonCreate\([^\n]*\)V(?:(?!\.end method)[\s\S])*?invoke-super(?:/range)?\s+\{[^\}]*\},\s*[^\n]*->onCreate\([^\n]*\)V\s*\n)"
                        )
                        new_content, n = super_re.subn(
                            r"\1\n" + hook_line,
                            content,
                            count=1,
                        )
                        if n == 0:
                            oncreate_re = re.compile(
                                r"(\.method\s+[^\n]*\bonCreate\([^\n]*\)V\s*\n(?:\s*\.[^\n]*\n)*?\s*\.(?:locals|registers)\s+\d+\s*\n)"
                            )
                            new_content, n = oncreate_re.subn(
                                r"\1\n" + hook_line,
                                content,
                                count=1,
                            )
                        if n > 0:
                            with open(candidate_path, "w", encoding="utf-8") as fp:
                                fp.write(new_content)
                            ht = f"{fqcn}.onCreate() ({os.path.relpath(candidate_path, decode_dir)})"
                            hooked_targets.append(ht)
                            self._log("PATCH", f"Hooked RuntimeGuard.install(Context) lifecycle guard into {ht}")
                            break
                    # Hook both Application and first Launcher Activity (up to 2 entrypoints)
                    if len(hooked_targets) >= 2:
                        break
            except Exception as e:
                self._log("WARN", f"Could not auto-hook Activity/Application onCreate: {e}")

        # 1c. Embed Policy, Whitelist & Perf Telemetry Config into assets/tkd_guard_config.json
        guard_payload = build_guard_config_payload(guard_config)
        assets_dir = os.path.join(decode_dir, "assets")
        os.makedirs(assets_dir, exist_ok=True)
        config_asset_path = os.path.join(assets_dir, "tkd_guard_config.json")
        with open(config_asset_path, "w", encoding="utf-8") as cfp:
            json.dump(guard_payload, cfp, indent=2)
        usb_status = "BLOCKED" if guard_payload["toggles"].get("block_usb_debugging") else "ALLOWED"
        dev_status = "BLOCKED" if guard_payload["toggles"].get("block_dev_options") else "ALLOWED"
        wl_count = len(guard_payload["whitelist_device_hashes"]) + len(guard_payload["whitelist_user_ids"])
        self._log(
            "PATCH",
            f"Embedded assets/tkd_guard_config.json (mask=0x{guard_payload['policy_mask']:04X}, mode={guard_payload['mode']}, "
            f"USB_DEBUG={usb_status}, DEV_OPTS={dev_status}, whitelist={wl_count}, perf_monitor={guard_payload['perf_monitor_enabled']})",
        )

        # 1d. If telemetry_url or remote_policy_url points to a local HTTP dev/emulator host (e.g., 10.0.2.2),
        #     whitelist ONLY that host for cleartext in network_security_config so Android 9+ allows live telemetry.
        self._allow_local_guard_telemetry_cleartext(decode_dir, manifest_path, guard_payload)

        hook_summary = ", ".join(hooked_targets) if hooked_targets else "none"
        abi_summary = ", ".join(injected_abis) if injected_abis else "Java-only"
        detail = (
            f"Injected RuntimeGuard v3.0 Async Zero-Jank ({len(injected_smali_files)} Smali classes + Native libtkdguard.so [{abi_summary}] "
            f"+ assets/tkd_guard_config.json [mode={guard_payload['mode']}, USB_DEBUG={usb_status}, DEV_OPTS={dev_status}, "
            f"whitelist={wl_count}, perf_monitor={'ON' if guard_payload['perf_monitor_enabled'] else 'OFF'}]) "
            f"hooked into: {hook_summary}."
        )
        applied.append({
            "fix_id": "missing_anti_tamper",
            "status": "patched",
            "file": f"{guard_pkg_rel} + lib/{{{abi_summary}}}/libtkdguard.so",
            "detail": detail,
        })
        return applied

    def _allow_local_guard_telemetry_cleartext(
        self,
        decode_dir: str,
        manifest_path: str,
        guard_payload: Dict[str, Any],
    ):
        """Allow cleartext HTTP strictly for local/emulator Guard Policy & Telemetry endpoints (e.g. 10.0.2.2)."""
        local_hosts: List[str] = []
        for key in ("telemetry_url", "remote_policy_url"):
            u = str(guard_payload.get(key) or "").strip()
            if not u.lower().startswith("http://"):
                continue
            host = (urlparse(u).hostname or "").strip().lower()
            if not host:
                continue
            is_local = (
                host in ("localhost", "127.0.0.1", "10.0.2.2", "10.0.3.2")
                or host.startswith("192.168.")
                or host.startswith("10.")
            )
            if is_local and host not in local_hosts:
                local_hosts.append(host)
        if not local_hosts:
            return

        xml_dir = os.path.join(decode_dir, "res", "xml")
        os.makedirs(xml_dir, exist_ok=True)

        # Check if AndroidManifest.xml already declares android:networkSecurityConfig
        self._register_xml_namespaces(manifest_path)
        m_tree = ET.parse(manifest_path)
        m_root = m_tree.getroot()
        app_el = m_root.find("application")
        target_xml = None
        if app_el is not None:
            existing_ref = app_el.get(f"{ANDROID_ATTR}networkSecurityConfig", "")
            if existing_ref.startswith("@xml/"):
                cand = os.path.join(xml_dir, existing_ref[5:] + ".xml")
                if os.path.isfile(cand):
                    target_xml = cand

        if target_xml is None:
            # Look for existing network-security-config xml file or create tkd_guard_netsec.xml
            for fname in sorted(os.listdir(xml_dir)):
                if not fname.endswith(".xml"):
                    continue
                fp = os.path.join(xml_dir, fname)
                try:
                    with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                        if "<network-security-config" in f.read():
                            target_xml = fp
                            break
                except Exception:
                    pass
            if target_xml is None:
                target_xml = os.path.join(xml_dir, "tkd_guard_netsec.xml")
                with open(target_xml, "w", encoding="utf-8") as f:
                    f.write(
                        '<?xml version="1.0" encoding="utf-8"?>\n'
                        '<network-security-config>\n'
                        '    <base-config cleartextTrafficPermitted="false">\n'
                        '        <trust-anchors>\n'
                        '            <certificates src="system" />\n'
                        '        </trust-anchors>\n'
                        '    </base-config>\n'
                        '</network-security-config>\n'
                    )
                if app_el is not None and not app_el.get(f"{ANDROID_ATTR}networkSecurityConfig"):
                    app_el.set(f"{ANDROID_ATTR}networkSecurityConfig", "@xml/tkd_guard_netsec")
                    m_tree.write(manifest_path, encoding="utf-8", xml_declaration=True)

        try:
            n_tree = ET.parse(target_xml)
            n_root = n_tree.getroot()
            existing_domains = {
                (d.text or "").strip().lower()
                for d in n_root.findall(".//domain-config[@cleartextTrafficPermitted='true']/domain")
            }
            added: List[str] = []
            for h in local_hosts:
                if h not in existing_domains:
                    dc = ET.SubElement(n_root, "domain-config", {"cleartextTrafficPermitted": "true"})
                    dom = ET.SubElement(dc, "domain", {"includeSubdomains": "false"})
                    dom.text = h
                    added.append(h)
            if added:
                n_tree.write(target_xml, encoding="utf-8", xml_declaration=True)
                self._log("PATCH", f"Allowed local dev HTTP cleartext in {os.path.relpath(target_xml, decode_dir)} for Guard telemetry: {', '.join(added)}")
        except Exception as exc:
            self._log("WARN", f"Skipped local telemetry network_security_config update: {exc}")

    def patch(
        self,
        fix_ids: List[str],
        guard_config: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Execute automated APK patching for the requested fix_ids (or ["all"]).
        Returns before/after scores, patch logs, patched APK path, and full re-scanned analysis.
        """
        self._log("INFO", f"Starting Automated APK Patcher on {os.path.basename(self.apk_path)}")

        # 1. Pre-patch analysis
        before_analysis = ApkAnalyzer(self.apk_path).analyze()
        before_score = before_analysis.get("security_score", 0)
        before_findings = before_analysis.get("findings", [])

        # Resolve requested fixes
        # Note: In "all" mode, apply runtime-safe patches that will NOT cause Force Close (FC)
        # (skip blind DEX Blowfish->AES & Firebase API key redaction unless explicitly requested).
        unsafe_for_batch = {"weak_crypto", "hardcoded_secrets"}
        requested: Set[str] = set()
        skipped_unsafe: List[str] = []
        if not fix_ids or "all" in fix_ids:
            for f in before_findings:
                fid = f.get("fix_id") or infer_fix_id_from_title(f.get("title", ""))
                if fid and fid in FIX_CATALOG:
                    if fid in unsafe_for_batch:
                        skipped_unsafe.append(fid)
                    else:
                        requested.add(fid)
            # Proactively include runtime-safe manifest/network hardening AND RuntimeGuard popup
            # so resource-obfuscated network_security_config.xml, exported_components, and
            # Magisk/Root/Frida/Emulator Popup Guard are always active.
            requested.update({
                "debuggable",
                "allow_backup",
                "uses_cleartext_traffic",
                "cleartext_domains",
                "trusts_user_certs",
                "debug_activities",
                "sensitive_activities",
                "exported_components",
                "missing_anti_tamper",
            })
            if skipped_unsafe:
                self._log(
                    "INFO",
                    f"Runtime-Safe Mode: skipped {', '.join(skipped_unsafe)} during batch 'all' to prevent Firebase/Crypto Force Close (can still be patched individually or via Fix Pack source code).",
                )
        else:
            for fid in fix_ids:
                resolved = fid if fid in FIX_CATALOG else infer_fix_id_from_title(fid)
                if resolved and resolved in FIX_CATALOG:
                    requested.add(resolved)

        if not requested:
            return {
                "success": False,
                "error": "Tidak ada celah yang dapat di-patch secara otomatis pada pilihan ini.",
                "before_score": before_score,
                "logs": self.logs,
            }

        self._log("INFO", f"Target fixes selected ({len(requested)}): {', '.join(sorted(requested))}")

        # Determine if we need full smali decode or fast resource-only decode
        needs_smali = any(FIX_CATALOG[fid]["needs_smali"] for fid in requested)
        only_resign = requested == {"debug_signed"}

        base_name = os.path.splitext(os.path.basename(self.apk_path))[0]
        # Avoid stacking _patched_patched
        clean_base = re.sub(r"_patched$", "", base_name)
        patched_filename = f"{clean_base}_patched.apk"
        patched_path = os.path.join(self.output_dir, patched_filename)

        work_dir = tempfile.mkdtemp(prefix="toolkitdev_patch_")
        decode_dir = os.path.join(work_dir, "decoded")
        rebuilt_apk = os.path.join(work_dir, "rebuilt.apk")
        aligned_apk = os.path.join(work_dir, "aligned.apk")

        patches_applied: List[Dict[str, Any]] = []

        try:
            if only_resign:
                shutil.copy2(self.apk_path, rebuilt_apk)
                self._log("INFO", "Signature-only remediation selected; skipping apktool decode/rebuild.")
            else:
                # 2. Decode with apktool
                os.makedirs(FRAMEWORK_DIR, exist_ok=True)
                tool_env = self._tool_env()
                apktool_cmd = self._find_apktool_cmd()
                decode_cmd = apktool_cmd + ["d", "-f", "-p", FRAMEWORK_DIR, "-o", decode_dir]
                if not needs_smali:
                    decode_cmd.append("-s")  # Fast mode: skip DEX disassembly
                    self._log("INFO", "Decoding APK via apktool (fast resource/manifest mode -s)...")
                else:
                    self._log("INFO", "Decoding APK via apktool (full smali + resource mode)...")
                decode_cmd.append(self.apk_path)

                proc = subprocess.run(decode_cmd, capture_output=True, text=True, timeout=300, env=tool_env)
                if proc.returncode != 0:
                    raise RuntimeError(f"apktool decode failed: {(proc.stderr or proc.stdout)[-800:]}")
                self._log("OK", "APK decoded successfully.")

                # 3. Apply Manifest patches
                manifest_fixes = requested & {
                    "debuggable",
                    "allow_backup",
                    "uses_cleartext_traffic",
                    "debug_activities",
                    "sensitive_activities",
                    "exported_components",
                    "dangerous_permissions",
                }
                if manifest_fixes:
                    manifest_path = os.path.join(decode_dir, "AndroidManifest.xml")
                    patches_applied.extend(self._patch_manifest(manifest_path, manifest_fixes, before_analysis))

                # 4. Apply Network Security Config patches
                netsec_fixes = requested & {"cleartext_domains", "trusts_user_certs"}
                if netsec_fixes:
                    patches_applied.extend(self._patch_network_security_config(decode_dir, netsec_fixes))

                # 5. Apply Smali / Resource patches
                smali_fixes = requested & {"weak_crypto", "hardcoded_secrets", "staging_endpoints"}
                if smali_fixes:
                    patches_applied.extend(self._patch_smali_and_resources(decode_dir, smali_fixes))

                # 5b. Inject RuntimeGuard v3.0 (Async Zero-Jank + Policy Matrix + Whitelist + Perf Monitor)
                if "missing_anti_tamper" in requested:
                    manifest_path = os.path.join(decode_dir, "AndroidManifest.xml")
                    patches_applied.extend(self._inject_runtime_guard(decode_dir, manifest_path, guard_config=guard_config))

                # 6. Rebuild APK via apktool
                self._log("INFO", "Rebuilding patched APK via apktool b...")
                build_cmd = apktool_cmd + ["b", "-p", FRAMEWORK_DIR, decode_dir, "-o", rebuilt_apk]
                proc = subprocess.run(build_cmd, capture_output=True, text=True, timeout=300, env=tool_env)
                if proc.returncode != 0:
                    raise RuntimeError(f"apktool build failed: {(proc.stderr or proc.stdout)[-800:]}")
                self._log("OK", "Patched APK rebuilt successfully.")

                # 6b. Strip build/tooling metadata leakage & flatten/obfuscate res/ folder structure via aapt2
                self._log("INFO", "Obfuscating APK resource paths (aapt2 --shorten-resource-paths) & stripping build metadata...")
                optimized_apk = os.path.join(work_dir, "optimized.apk")
                opt_cmd = [
                    self._find_sdk_build_tool("aapt2"),
                    "optimize",
                    "--shorten-resource-paths",
                    "-o",
                    optimized_apk,
                    rebuilt_apk,
                ]
                opt_proc = subprocess.run(opt_cmd, capture_output=True, text=True, timeout=180)
                if opt_proc.returncode == 0 and os.path.isfile(optimized_apk):
                    # Strip non-essential build metadata files while preserving META-INF/services/ and enforcing uncompressed .so
                    stripped_apk = os.path.join(work_dir, "stripped.apk")
                    stripped_count = 0
                    try:
                        stripped_count = self._ensure_uncompressed_so_and_strip_meta(
                            optimized_apk, stripped_apk, strip_meta=True
                        )
                        rebuilt_apk = stripped_apk
                    except Exception:
                        rebuilt_apk = optimized_apk

                    patches_applied.append({
                        "fix_id": "obfuscate_structure",
                        "status": "patched",
                        "file": "res/* & META-INF/*",
                        "detail": f"Flattened & obfuscated all res/ folder paths via aapt2 (--shorten-resource-paths) and stripped {stripped_count} build metadata file(s).",
                    })
                    self._log("OK", f"Resource paths flattened/obfuscated & {stripped_count} metadata file(s) stripped.")
                else:
                    self._log("WARN", f"aapt2 optimize skipped: {(opt_proc.stderr or opt_proc.stdout)[-200:]}")
                    # Still strip build metadata & guarantee all .so files are uncompressed ZIP_STORED for extractNativeLibs="false"
                    uncompressed_apk = os.path.join(work_dir, "uncompressed_so.apk")
                    try:
                        stripped_count = self._ensure_uncompressed_so_and_strip_meta(rebuilt_apk, uncompressed_apk, strip_meta=True)
                        rebuilt_apk = uncompressed_apk
                        if stripped_count > 0:
                            patches_applied.append({
                                "fix_id": "obfuscate_structure",
                                "status": "patched",
                                "file": "root & META-INF/*",
                                "detail": f"Stripped {stripped_count} build/SDK metadata file(s) from APK.",
                            })
                    except Exception:
                        pass

                # 6c. Apply AppSealing DEX Vault (encrypt all original classes*.dex into assets/tkd_seal.dat)
                if getattr(self, "_seal_config", None) and self._seal_config.get("enabled"):
                    sealed_apk = os.path.join(work_dir, "sealed.apk")
                    try:
                        seal_res = self._apply_app_sealing_to_apk(rebuilt_apk, sealed_apk, self._seal_config)
                        if seal_res.get("sealed"):
                            rebuilt_apk = sealed_apk
                            if seal_res.get("reused_existing"):
                                detail = (
                                    f"Preserved existing AppSealing DEX Vault assets/tkd_seal.dat "
                                    f"({seal_res['seal_bytes'] / (1024 * 1024):.2f} MB) with updated {seal_res['stub_bytes'] // 1024} KB stub classes.dex."
                                )
                            else:
                                detail = (
                                    f"Encrypted {seal_res['dex_count']} original DEX file(s) "
                                    f"({seal_res['orig_bytes'] / (1024 * 1024):.2f} MB -> {seal_res['seal_bytes'] / (1024 * 1024):.2f} MB ChaCha20+zlib) "
                                    f"into zero-copy assets/tkd_seal.dat; APK now exposes only {seal_res['stub_bytes'] // 1024} KB stub classes.dex."
                                )
                            patches_applied.append({
                                "fix_id": "app_sealing",
                                "status": "patched",
                                "file": "classes.dex -> assets/tkd_seal.dat",
                                "detail": detail,
                            })
                            self._log("OK", f"AppSealing: {detail}")
                    except Exception as seal_exc:
                        self._log("WARN", f"AppSealing step skipped: {seal_exc}")

            # 7. Zipalign (prefer 16KB page alignment for Android 15+ .so compatibility, fallback to 4KB)
            zipalign_bin, supports_16kb = self._find_best_zipalign()
            if supports_16kb:
                self._log("INFO", f"Running zipalign (16KB page alignment via {os.path.basename(os.path.dirname(zipalign_bin))})...")
                align_cmd = [zipalign_bin, "-f", "-P", "16", "4", rebuilt_apk, aligned_apk]
            else:
                self._log("INFO", "Running zipalign (4KB page alignment)...")
                align_cmd = [zipalign_bin, "-f", "-p", "4", rebuilt_apk, aligned_apk]
            proc = subprocess.run(align_cmd, capture_output=True, text=True, timeout=120)
            if proc.returncode != 0:
                align_cmd_fb = [zipalign_bin, "-f", "-p", "4", rebuilt_apk, aligned_apk]
                proc2 = subprocess.run(align_cmd_fb, capture_output=True, text=True, timeout=120)
                if proc2.returncode != 0:
                    align_cmd_fb2 = ["zipalign", "-f", "4", rebuilt_apk, aligned_apk]
                    proc3 = subprocess.run(align_cmd_fb2, capture_output=True, text=True, timeout=120)
                    if proc3.returncode != 0:
                        raise RuntimeError(f"zipalign failed: {(proc3.stderr or proc3.stdout)[-500:]}")
            self._log("OK", "APK zipaligned.")

            # 8. Sign with Release Keystore (v1 + v2 + v3)
            keystore = self._ensure_release_keystore()
            apksigner_bin = self._find_sdk_build_tool("apksigner")
            tool_env = self._tool_env()
            self._log("INFO", "Signing APK with Enterprise Release Keystore (v1/v2/v3)...")
            sign_cmd = [
                apksigner_bin,
                "sign",
                "--ks", keystore,
                "--ks-key-alias", KEYSTORE_ALIAS,
                "--ks-pass", f"pass:{KEYSTORE_PASS}",
                "--key-pass", f"pass:{KEYSTORE_PASS}",
                "--v1-signing-enabled", "true",
                "--v2-signing-enabled", "true",
                "--v3-signing-enabled", "true",
                "--out", patched_path,
                aligned_apk,
            ]
            proc = subprocess.run(sign_cmd, capture_output=True, text=True, timeout=180, env=tool_env)
            if proc.returncode != 0:
                raise RuntimeError(f"apksigner failed: {(proc.stderr or proc.stdout)[-500:]}")

            if "debug_signed" in requested:
                patches_applied.append({
                    "fix_id": "debug_signed",
                    "status": "patched",
                    "file": "META-INF / APK Signature Block",
                    "detail": "Re-signed APK with RSA-2048 ToolKitDev Enterprise Release Keystore (v1/v2/v3).",
                })

            # Verify signature
            verify_proc = subprocess.run([apksigner_bin, "verify", patched_path], capture_output=True, text=True, timeout=60, env=tool_env)
            signature_verified = verify_proc.returncode == 0
            self._log("OK", f"APK signed & verified (apksigner verify = {signature_verified}).")

            # 9. Re-scan patched APK to prove vulnerabilities are closed
            self._log("INFO", f"Re-scanning {patched_filename} with ApkAnalyzer to verify closure...")
            after_analysis = ApkAnalyzer(patched_path).analyze()
            after_score = after_analysis.get("security_score", 0)
            after_findings = after_analysis.get("findings", [])

            before_titles = {f.get("title") for f in before_findings}
            after_titles = {f.get("title") for f in after_findings}
            closed_findings = [f.get("title") for f in before_findings if f.get("title") not in after_titles]

            self._log(
                "OK",
                f"Verification complete! Score: {before_score} -> {after_score} (+{after_score - before_score} pts). "
                f"Findings: {len(before_findings)} -> {len(after_findings)}.",
            )

            return {
                "success": True,
                "source_file": os.path.basename(self.apk_path),
                "patched_file": patched_filename,
                "patched_path": patched_path,
                "download_url": f"/api/apk/download-patched?file={patched_filename}",
                "signature_verified": signature_verified,
                "before_score": before_score,
                "after_score": after_score,
                "score_delta": after_score - before_score,
                "before_findings_count": len(before_findings),
                "after_findings_count": len(after_findings),
                "closed_findings": closed_findings,
                "skipped_unsafe": skipped_unsafe,
                "patches_applied": patches_applied,
                "logs": self.logs,
                "new_analysis": after_analysis,
            }
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)
