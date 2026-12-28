.class public Lcom/toolkitdev/security/RuntimeGuard;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"


# annotations
.annotation system Ldalvik/annotation/MemberClasses;
    value = {
        Lcom/toolkitdev/security/RuntimeGuard$DerElement;,
        Lcom/toolkitdev/security/RuntimeGuard$ExitListener;,
        Lcom/toolkitdev/security/RuntimeGuard$GuardCallbacks;
    }
.end annotation


# static fields
.field private static final CONFIG_ASSET:Ljava/lang/String; = "tkd_guard_config.json"

.field private static final DEFAULT_SCAN_COOLDOWN_MS:J = 0xea60L

.field public static final FLAG_BOOTLOADER_PROP:I = 0x8

.field public static final FLAG_DEBUGGER_TRACER:I = 0x20

.field public static final FLAG_DEV_OPTIONS:I = 0x800

.field public static final FLAG_EMULATOR:I = 0x40

.field public static final FLAG_FRIDA_ACTIVE:I = 0x200

.field public static final FLAG_HIDDEN_ROOT_APP:I = 0x4

.field public static final FLAG_HOOK_FRAMEWORK:I = 0x10

.field public static final FLAG_MEMORY_HOOK:I = 0x100

.field public static final FLAG_ROOT_BINARY:I = 0x1

.field public static final FLAG_ROOT_MOUNT:I = 0x2

.field public static final FLAG_SELINUX_TAMPER:I = 0x80

.field public static final FLAG_USB_DEBUG:I = 0x400

.field private static final FRAME_SAMPLE_WINDOW_MS:J = 0x3a98L

.field private static final HEADLESS_FALLBACK_DELAY_MS:J = 0xdacL

.field private static final PERF_TAG:Ljava/lang/String; = "ToolKitDevPerf"

.field private static final POLICY_DEFAULT_MASK:I = 0x3ff

.field private static final POST_FIRST_FRAME_SETTLE_MS:J = 0x708L

.field private static final PREFS_NAME:Ljava/lang/String; = "tkd_guard_v3_prefs"

.field private static final REMOTE_POLICY_REFRESH_MS:J = 0xdbba0L

.field private static final SLOW_SCAN_BACKOFF_THRESHOLD_MS:J = 0xfaL

.field private static final TAG:Ljava/lang/String; = "ToolKitDevGuard"

.field private static volatile sAppContext:Landroid/content/Context;

.field private static volatile sAttestationChecked:Z

.field private static volatile sCachedAttestationThreat:Ljava/lang/String;

.field private static volatile sCheckTeeAttestation:Z

.field private static volatile sColdStartMs:J

.field private static final sColdStartSettled:Ljava/util/concurrent/atomic/AtomicBoolean;

.field private static final sColdStartTelemetrySent:Ljava/util/concurrent/atomic/AtomicBoolean;

.field private static volatile sConfigLoaded:Z

.field private static volatile sCurrentActivityRef:Ljava/lang/ref/WeakReference;
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "Ljava/lang/ref/WeakReference<",
            "Landroid/app/Activity;",
            ">;"
        }
    .end annotation
.end field

.field private static volatile sCurrentUserId:Ljava/lang/String;

.field private static volatile sDeviceHash:Ljava/lang/String;

.field private static volatile sDialogShownActivityHash:I

.field private static volatile sEnforcementMode:Ljava/lang/String;

.field private static final sFirstFrameCaptured:Ljava/util/concurrent/atomic/AtomicBoolean;

.field private static volatile sFrameListener:Landroid/view/Window$OnFrameMetricsAvailableListener;

.field private static volatile sFrameMetricsHandler:Landroid/os/Handler;

.field private static volatile sFrameMetricsThread:Landroid/os/HandlerThread;

.field private static final sFrozenFrames:Ljava/util/concurrent/atomic/AtomicInteger;

.field private static volatile sGuardExecutor:Ljava/util/concurrent/ExecutorService;

.field private static volatile sGuardInitMainThreadMs:J

.field private static final sInitialScanScheduled:Ljava/util/concurrent/atomic/AtomicBoolean;

.field private static volatile sInstallStartElapsedMs:J

.field private static volatile sInstalled:Z

.field private static final sJankFrames:Ljava/util/concurrent/atomic/AtomicInteger;

.field private static volatile sKillScheduled:Z

.field private static volatile sLastDeepScanElapsedMs:J

.field private static volatile sLastRemoteFetchElapsedMs:J

.field private static volatile sLastScanDurationMs:J

.field private static volatile sLastTelemetryPushElapsedMs:J

.field private static volatile sLastThreatResult:Ljava/lang/String;

.field private static volatile sNativeLoadAttempted:Z

.field private static volatile sNativeLoaded:Z

.field private static volatile sPerfMonitorEnabled:Z

.field private static volatile sPolicyMask:I

.field private static volatile sRawAndroidId:Ljava/lang/String;

.field private static volatile sRemotePolicyUrl:Ljava/lang/String;

.field private static volatile sScanCooldownMs:J

.field private static final sScanInFlight:Ljava/util/concurrent/atomic/AtomicBoolean;

.field private static volatile sTelemetryUrl:Ljava/lang/String;

.field private static final sTotalFrames:Ljava/util/concurrent/atomic/AtomicInteger;

.field private static volatile sWhitelistAllowMask:I

.field private static final sWhitelistedDeviceHashes:Ljava/util/Set;
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "Ljava/util/Set<",
            "Ljava/lang/String;",
            ">;"
        }
    .end annotation
.end field

.field private static final sWhitelistedUserIds:Ljava/util/Set;
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "Ljava/util/Set<",
            "Ljava/lang/String;",
            ">;"
        }
    .end annotation
.end field


# direct methods
.method static constructor <clinit>()V
    .locals 6

    .line 110
    const/4 v0, 0x0

    sput-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoadAttempted:Z

    .line 111
    sput-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z

    .line 112
    sput-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sInstalled:Z

    .line 113
    sput-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sConfigLoaded:Z

    .line 114
    sput-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z

    .line 115
    const/4 v1, 0x0

    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    .line 116
    sput-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sKillScheduled:Z

    .line 117
    sput v0, Lcom/toolkitdev/security/RuntimeGuard;->sDialogShownActivityHash:I

    .line 120
    const/16 v2, 0x3ff

    sput v2, Lcom/toolkitdev/security/RuntimeGuard;->sPolicyMask:I

    .line 121
    const/4 v2, 0x1

    sput-boolean v2, Lcom/toolkitdev/security/RuntimeGuard;->sCheckTeeAttestation:Z

    .line 122
    const-string v3, "enforce"

    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sEnforcementMode:Ljava/lang/String;

    .line 123
    const-wide/32 v3, 0xea60

    sput-wide v3, Lcom/toolkitdev/security/RuntimeGuard;->sScanCooldownMs:J

    .line 124
    const/16 v3, 0xfff

    sput v3, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistAllowMask:I

    .line 125
    new-instance v3, Ljava/util/HashSet;

    invoke-direct {v3}, Ljava/util/HashSet;-><init>()V

    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    .line 126
    new-instance v3, Ljava/util/HashSet;

    invoke-direct {v3}, Ljava/util/HashSet;-><init>()V

    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    .line 127
    const-string v3, ""

    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    .line 128
    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sDeviceHash:Ljava/lang/String;

    .line 129
    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sRawAndroidId:Ljava/lang/String;

    .line 130
    const-wide/16 v4, 0x0

    sput-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sLastRemoteFetchElapsedMs:J

    .line 131
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sFrameListener:Landroid/view/Window$OnFrameMetricsAvailableListener;

    .line 132
    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sRemotePolicyUrl:Ljava/lang/String;

    .line 133
    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sTelemetryUrl:Ljava/lang/String;

    .line 134
    sput-boolean v2, Lcom/toolkitdev/security/RuntimeGuard;->sPerfMonitorEnabled:Z

    .line 137
    new-instance v2, Ljava/util/concurrent/atomic/AtomicBoolean;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicBoolean;-><init>(Z)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sScanInFlight:Ljava/util/concurrent/atomic/AtomicBoolean;

    .line 138
    sput-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sLastDeepScanElapsedMs:J

    .line 139
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    .line 140
    new-instance v2, Ljava/lang/ref/WeakReference;

    invoke-direct {v2, v1}, Ljava/lang/ref/WeakReference;-><init>(Ljava/lang/Object;)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentActivityRef:Ljava/lang/ref/WeakReference;

    .line 141
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sAppContext:Landroid/content/Context;

    .line 144
    sput-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sInstallStartElapsedMs:J

    .line 145
    sput-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sGuardInitMainThreadMs:J

    .line 146
    const-wide/16 v2, -0x1

    sput-wide v2, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartMs:J

    .line 147
    sput-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sLastScanDurationMs:J

    .line 148
    new-instance v2, Ljava/util/concurrent/atomic/AtomicBoolean;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicBoolean;-><init>(Z)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sFirstFrameCaptured:Ljava/util/concurrent/atomic/AtomicBoolean;

    .line 149
    new-instance v2, Ljava/util/concurrent/atomic/AtomicBoolean;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicBoolean;-><init>(Z)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartSettled:Ljava/util/concurrent/atomic/AtomicBoolean;

    .line 150
    new-instance v2, Ljava/util/concurrent/atomic/AtomicBoolean;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicBoolean;-><init>(Z)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sInitialScanScheduled:Ljava/util/concurrent/atomic/AtomicBoolean;

    .line 151
    new-instance v2, Ljava/util/concurrent/atomic/AtomicBoolean;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicBoolean;-><init>(Z)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartTelemetrySent:Ljava/util/concurrent/atomic/AtomicBoolean;

    .line 152
    new-instance v2, Ljava/util/concurrent/atomic/AtomicInteger;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicInteger;-><init>(I)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sTotalFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    .line 153
    new-instance v2, Ljava/util/concurrent/atomic/AtomicInteger;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicInteger;-><init>(I)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sJankFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    .line 154
    new-instance v2, Ljava/util/concurrent/atomic/AtomicInteger;

    invoke-direct {v2, v0}, Ljava/util/concurrent/atomic/AtomicInteger;-><init>(I)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sFrozenFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    .line 155
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsThread:Landroid/os/HandlerThread;

    .line 156
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsHandler:Landroid/os/Handler;

    .line 157
    sput-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sLastTelemetryPushElapsedMs:J

    .line 158
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sGuardExecutor:Ljava/util/concurrent/ExecutorService;

    return-void
.end method

.method public constructor <init>()V
    .locals 0

    .line 80
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method

.method static synthetic access$100()Ljava/util/concurrent/atomic/AtomicBoolean;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sFirstFrameCaptured:Ljava/util/concurrent/atomic/AtomicBoolean;

    return-object v0
.end method

.method static synthetic access$1000()Ljava/lang/String;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sTelemetryUrl:Ljava/lang/String;

    return-object v0
.end method

.method static synthetic access$1100(Landroid/app/Activity;)V
    .locals 0

    .line 80
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->terminateActivityAndApp(Landroid/app/Activity;)V

    return-void
.end method

.method static synthetic access$1200(Landroid/content/Context;)V
    .locals 0

    .line 80
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->loadEmbeddedConfigOnce(Landroid/content/Context;)V

    return-void
.end method

.method static synthetic access$1300(Landroid/content/Context;)V
    .locals 0

    .line 80
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->fetchRemotePolicySync(Landroid/content/Context;)V

    return-void
.end method

.method static synthetic access$1402(J)J
    .locals 0

    .line 80
    sput-wide p0, Lcom/toolkitdev/security/RuntimeGuard;->sLastDeepScanElapsedMs:J

    return-wide p0
.end method

.method static synthetic access$1500()J
    .locals 2

    .line 80
    sget-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sLastScanDurationMs:J

    return-wide v0
.end method

.method static synthetic access$1600()J
    .locals 2

    .line 80
    sget-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sScanCooldownMs:J

    return-wide v0
.end method

.method static synthetic access$1602(J)J
    .locals 0

    .line 80
    sput-wide p0, Lcom/toolkitdev/security/RuntimeGuard;->sScanCooldownMs:J

    return-wide p0
.end method

.method static synthetic access$1700(Landroid/content/Context;Ljava/lang/String;)V
    .locals 0

    .line 80
    invoke-static {p0, p1}, Lcom/toolkitdev/security/RuntimeGuard;->scheduleTelemetryPush(Landroid/content/Context;Ljava/lang/String;)V

    return-void
.end method

.method static synthetic access$1800()Ljava/lang/ref/WeakReference;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentActivityRef:Ljava/lang/ref/WeakReference;

    return-object v0
.end method

.method static synthetic access$1802(Ljava/lang/ref/WeakReference;)Ljava/lang/ref/WeakReference;
    .locals 0

    .line 80
    sput-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentActivityRef:Ljava/lang/ref/WeakReference;

    return-object p0
.end method

.method static synthetic access$1900(Landroid/content/Context;Ljava/lang/String;Z)V
    .locals 0

    .line 80
    invoke-static {p0, p1, p2}, Lcom/toolkitdev/security/RuntimeGuard;->handleThreatResult(Landroid/content/Context;Ljava/lang/String;Z)V

    return-void
.end method

.method static synthetic access$200()J
    .locals 2

    .line 80
    sget-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sInstallStartElapsedMs:J

    return-wide v0
.end method

.method static synthetic access$2000()Ljava/util/concurrent/atomic/AtomicBoolean;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sScanInFlight:Ljava/util/concurrent/atomic/AtomicBoolean;

    return-object v0
.end method

.method static synthetic access$2100()Landroid/content/Context;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sAppContext:Landroid/content/Context;

    return-object v0
.end method

.method static synthetic access$2200(Landroid/app/Activity;)V
    .locals 0

    .line 80
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->captureColdStartOnFirstFrame(Landroid/app/Activity;)V

    return-void
.end method

.method static synthetic access$300()J
    .locals 2

    .line 80
    sget-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartMs:J

    return-wide v0
.end method

.method static synthetic access$302(J)J
    .locals 0

    .line 80
    sput-wide p0, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartMs:J

    return-wide p0
.end method

.method static synthetic access$400(Landroid/app/Activity;)V
    .locals 0

    .line 80
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->attachFrameMetricsMonitor(Landroid/app/Activity;)V

    return-void
.end method

.method static synthetic access$500()Ljava/util/concurrent/atomic/AtomicBoolean;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartSettled:Ljava/util/concurrent/atomic/AtomicBoolean;

    return-object v0
.end method

.method static synthetic access$600(Landroid/content/Context;Z)V
    .locals 0

    .line 80
    invoke-static {p0, p1}, Lcom/toolkitdev/security/RuntimeGuard;->scheduleAsyncSecurityCheck(Landroid/content/Context;Z)V

    return-void
.end method

.method static synthetic access$700()Ljava/util/concurrent/atomic/AtomicInteger;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sTotalFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    return-object v0
.end method

.method static synthetic access$800()Ljava/util/concurrent/atomic/AtomicInteger;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sFrozenFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    return-object v0
.end method

.method static synthetic access$900()Ljava/util/concurrent/atomic/AtomicInteger;
    .locals 1

    .line 80
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sJankFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    return-object v0
.end method

.method private static applyPolicyJson(Ljava/lang/String;)V
    .locals 6

    .line 936
    if-eqz p0, :cond_12

    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v0

    const/4 v1, 0x2

    if-ge v0, v1, :cond_0

    goto/16 :goto_6

    .line 938
    :cond_0
    :try_start_0
    new-instance v0, Lorg/json/JSONObject;

    invoke-direct {v0, p0}, Lorg/json/JSONObject;-><init>(Ljava/lang/String;)V

    .line 939
    const-string p0, "policy_mask"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_1

    .line 940
    const-string p0, "policy_mask"

    sget v1, Lcom/toolkitdev/security/RuntimeGuard;->sPolicyMask:I

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optInt(Ljava/lang/String;I)I

    move-result p0

    sput p0, Lcom/toolkitdev/security/RuntimeGuard;->sPolicyMask:I

    .line 942
    :cond_1
    const-string p0, "check_tee_attestation"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_2

    .line 943
    const-string p0, "check_tee_attestation"

    sget-boolean v1, Lcom/toolkitdev/security/RuntimeGuard;->sCheckTeeAttestation:Z

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optBoolean(Ljava/lang/String;Z)Z

    move-result p0

    sput-boolean p0, Lcom/toolkitdev/security/RuntimeGuard;->sCheckTeeAttestation:Z

    .line 945
    :cond_2
    const-string p0, "mode"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_4

    .line 946
    const-string p0, "mode"

    const-string v1, "enforce"

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object p0

    .line 947
    const-string v1, "enforce"

    invoke-virtual {v1, p0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v1

    if-nez v1, :cond_3

    const-string v1, "warn"

    invoke-virtual {v1, p0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v1

    if-nez v1, :cond_3

    const-string v1, "monitor"

    invoke-virtual {v1, p0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v1

    if-eqz v1, :cond_4

    .line 948
    :cond_3
    sput-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sEnforcementMode:Ljava/lang/String;

    .line 951
    :cond_4
    const-string p0, "scan_cooldown_ms"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_5

    .line 952
    const-string p0, "scan_cooldown_ms"

    const-wide/32 v1, 0xea60

    invoke-virtual {v0, p0, v1, v2}, Lorg/json/JSONObject;->optLong(Ljava/lang/String;J)J

    move-result-wide v1

    .line 953
    const-wide/16 v3, 0x1388

    cmp-long p0, v1, v3

    if-ltz p0, :cond_5

    const-wide/32 v3, 0x927c0

    cmp-long p0, v1, v3

    if-gtz p0, :cond_5

    sput-wide v1, Lcom/toolkitdev/security/RuntimeGuard;->sScanCooldownMs:J

    .line 955
    :cond_5
    const-string p0, "whitelist_allow_mask"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_6

    .line 956
    const-string p0, "whitelist_allow_mask"

    sget v1, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistAllowMask:I

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optInt(Ljava/lang/String;I)I

    move-result p0

    sput p0, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistAllowMask:I

    .line 958
    :cond_6
    const-string p0, "remote_policy_url"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_7

    .line 959
    const-string p0, "remote_policy_url"

    const-string v1, ""

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object p0

    .line 960
    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v1

    if-lez v1, :cond_7

    sput-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sRemotePolicyUrl:Ljava/lang/String;

    .line 962
    :cond_7
    const-string p0, "telemetry_url"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_8

    .line 963
    const-string p0, "telemetry_url"

    const-string v1, ""

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object p0

    .line 964
    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v1

    if-lez v1, :cond_8

    sput-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sTelemetryUrl:Ljava/lang/String;

    .line 966
    :cond_8
    const-string p0, "perf_monitor_enabled"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_9

    .line 967
    const-string p0, "perf_monitor_enabled"

    const/4 v1, 0x1

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optBoolean(Ljava/lang/String;Z)Z

    move-result p0

    sput-boolean p0, Lcom/toolkitdev/security/RuntimeGuard;->sPerfMonitorEnabled:Z

    .line 969
    :cond_9
    const-string p0, "bypass"

    const/4 v1, 0x0

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optBoolean(Ljava/lang/String;Z)Z

    move-result p0

    if-eqz p0, :cond_a

    .line 970
    sput v1, Lcom/toolkitdev/security/RuntimeGuard;->sPolicyMask:I

    .line 972
    :cond_a
    const-string p0, "whitelisted"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_b

    const-string p0, "whitelisted"

    invoke-virtual {v0, p0, v1}, Lorg/json/JSONObject;->optBoolean(Ljava/lang/String;Z)Z

    move-result p0

    if-nez p0, :cond_b

    .line 973
    sget-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    monitor-enter p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_4

    .line 974
    :try_start_1
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    invoke-interface {v2}, Ljava/util/Set;->clear()V

    .line 975
    monitor-exit p0
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    .line 976
    :try_start_2
    sget-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    monitor-enter p0
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_4

    .line 977
    :try_start_3
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    invoke-interface {v2}, Ljava/util/Set;->clear()V

    .line 978
    monitor-exit p0

    goto :goto_0

    :catchall_0
    move-exception v0

    monitor-exit p0
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_0

    :try_start_4
    throw v0
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_4

    .line 975
    :catchall_1
    move-exception v0

    :try_start_5
    monitor-exit p0
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_1

    :try_start_6
    throw v0

    .line 980
    :cond_b
    :goto_0
    const-string p0, "whitelist_device_hashes"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_e

    .line 981
    const-string p0, "whitelist_device_hashes"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->optJSONArray(Ljava/lang/String;)Lorg/json/JSONArray;

    move-result-object p0

    .line 982
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    monitor-enter v2
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_4

    .line 983
    :try_start_7
    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    invoke-interface {v3}, Ljava/util/Set;->clear()V

    .line 984
    if-eqz p0, :cond_d

    .line 985
    const/4 v3, 0x0

    :goto_1
    invoke-virtual {p0}, Lorg/json/JSONArray;->length()I

    move-result v4

    if-ge v3, v4, :cond_d

    .line 986
    const-string v4, ""

    invoke-virtual {p0, v3, v4}, Lorg/json/JSONArray;->optString(ILjava/lang/String;)Ljava/lang/String;

    move-result-object v4

    invoke-virtual {v4}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v4

    invoke-virtual {v4}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v4

    .line 987
    invoke-virtual {v4}, Ljava/lang/String;->length()I

    move-result v5

    if-lez v5, :cond_c

    sget-object v5, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    invoke-interface {v5, v4}, Ljava/util/Set;->add(Ljava/lang/Object;)Z

    .line 985
    :cond_c
    add-int/lit8 v3, v3, 0x1

    goto :goto_1

    .line 990
    :cond_d
    monitor-exit v2

    goto :goto_2

    :catchall_2
    move-exception p0

    monitor-exit v2
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_2

    :try_start_8
    throw p0

    .line 992
    :cond_e
    :goto_2
    const-string p0, "whitelist_user_ids"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->has(Ljava/lang/String;)Z

    move-result p0

    if-eqz p0, :cond_11

    .line 993
    const-string p0, "whitelist_user_ids"

    invoke-virtual {v0, p0}, Lorg/json/JSONObject;->optJSONArray(Ljava/lang/String;)Lorg/json/JSONArray;

    move-result-object p0

    .line 994
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    monitor-enter v0
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_4

    .line 995
    :try_start_9
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    invoke-interface {v2}, Ljava/util/Set;->clear()V

    .line 996
    if-eqz p0, :cond_10

    .line 997
    nop

    :goto_3
    invoke-virtual {p0}, Lorg/json/JSONArray;->length()I

    move-result v2

    if-ge v1, v2, :cond_10

    .line 998
    const-string v2, ""

    invoke-virtual {p0, v1, v2}, Lorg/json/JSONArray;->optString(ILjava/lang/String;)Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v2

    .line 999
    invoke-virtual {v2}, Ljava/lang/String;->length()I

    move-result v3

    if-lez v3, :cond_f

    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    invoke-interface {v3, v2}, Ljava/util/Set;->add(Ljava/lang/Object;)Z

    .line 997
    :cond_f
    add-int/lit8 v1, v1, 0x1

    goto :goto_3

    .line 1002
    :cond_10
    monitor-exit v0

    goto :goto_4

    :catchall_3
    move-exception p0

    monitor-exit v0
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_3

    :try_start_a
    throw p0
    :try_end_a
    .catchall {:try_start_a .. :try_end_a} :catchall_4

    .line 1006
    :cond_11
    :goto_4
    goto :goto_5

    .line 1004
    :catchall_4
    move-exception p0

    .line 1005
    const-string v0, "ToolKitDevGuard"

    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v2, "Policy JSON parse skipped: "

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object p0

    invoke-virtual {v1, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    invoke-static {v0, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    .line 1007
    :goto_5
    return-void

    .line 936
    :cond_12
    :goto_6
    return-void
.end method

.method private static attachFrameMetricsMonitor(Landroid/app/Activity;)V
    .locals 8

    .line 1110
    sget-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sPerfMonitorEnabled:Z

    if-eqz v0, :cond_4

    if-eqz p0, :cond_4

    sget v0, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v1, 0x18

    if-ge v0, v1, :cond_0

    goto :goto_2

    .line 1112
    :cond_0
    sget-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sInstallStartElapsedMs:J

    .line 1113
    const-wide/16 v2, 0x0

    cmp-long v4, v0, v2

    if-lez v4, :cond_3

    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v2

    sub-long/2addr v2, v0

    const-wide/16 v4, 0x3a98

    cmp-long v6, v2, v4

    if-lez v6, :cond_1

    goto :goto_1

    .line 1115
    :cond_1
    :try_start_0
    invoke-virtual {p0}, Landroid/app/Activity;->getWindow()Landroid/view/Window;

    move-result-object p0

    .line 1116
    if-nez p0, :cond_2

    return-void

    .line 1117
    :cond_2
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->ensureFrameMetricsThread()V

    .line 1118
    new-instance v2, Lcom/toolkitdev/security/RuntimeGuard$3;

    invoke-direct {v2}, Lcom/toolkitdev/security/RuntimeGuard$3;-><init>()V

    .line 1131
    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsHandler:Landroid/os/Handler;

    invoke-virtual {p0, v2, v3}, Landroid/view/Window;->addOnFrameMetricsAvailableListener(Landroid/view/Window$OnFrameMetricsAvailableListener;Landroid/os/Handler;)V

    .line 1132
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v6

    sub-long/2addr v6, v0

    sub-long/2addr v4, v6

    const-wide/16 v0, 0x3e8

    invoke-static {v0, v1, v4, v5}, Ljava/lang/Math;->max(JJ)J

    move-result-wide v0

    .line 1133
    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsHandler:Landroid/os/Handler;

    new-instance v4, Lcom/toolkitdev/security/RuntimeGuard$4;

    invoke-direct {v4, p0, v2}, Lcom/toolkitdev/security/RuntimeGuard$4;-><init>(Landroid/view/Window;Landroid/view/Window$OnFrameMetricsAvailableListener;)V

    invoke-virtual {v3, v4, v0, v1}, Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    .line 1139
    :catchall_0
    move-exception p0

    :goto_0
    nop

    .line 1140
    return-void

    .line 1113
    :cond_3
    :goto_1
    return-void

    .line 1110
    :cond_4
    :goto_2
    return-void
.end method

.method private static captureColdStartOnFirstFrame(Landroid/app/Activity;)V
    .locals 2

    .line 1063
    if-eqz p0, :cond_3

    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sFirstFrameCaptured:Ljava/util/concurrent/atomic/AtomicBoolean;

    invoke-virtual {v0}, Ljava/util/concurrent/atomic/AtomicBoolean;->get()Z

    move-result v0

    if-eqz v0, :cond_0

    goto :goto_1

    .line 1065
    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/app/Activity;->getWindow()Landroid/view/Window;

    move-result-object v0

    .line 1066
    if-nez v0, :cond_1

    return-void

    .line 1067
    :cond_1
    invoke-virtual {v0}, Landroid/view/Window;->getDecorView()Landroid/view/View;

    move-result-object v0

    .line 1068
    if-nez v0, :cond_2

    return-void

    .line 1069
    :cond_2
    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$2;

    invoke-direct {v1, p0}, Lcom/toolkitdev/security/RuntimeGuard$2;-><init>(Landroid/app/Activity;)V

    invoke-virtual {v0, v1}, Landroid/view/View;->post(Ljava/lang/Runnable;)Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    .line 1106
    :catchall_0
    move-exception p0

    :goto_0
    nop

    .line 1107
    return-void

    .line 1063
    :cond_3
    :goto_1
    return-void
.end method

.method private static checkHardwareKeyAttestation(Landroid/content/Context;)Ljava/lang/String;
    .locals 20

    .line 361
    move-object/from16 v0, p0

    const-string v1, "tricky"

    const-string v2, "aosp"

    const-string v3, "software attestation"

    const-string v4, "AndroidKeyStore"

    const-string v5, "ToolKitDevGuard"

    sget-boolean v6, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z

    if-eqz v6, :cond_0

    .line 362
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    return-object v0

    .line 364
    :cond_0
    sget v6, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v7, 0x18

    const/4 v8, 0x0

    const/4 v9, 0x1

    if-ge v6, v7, :cond_1

    .line 365
    sput-boolean v9, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z

    .line 366
    return-object v8

    .line 371
    :cond_1
    nop

    .line 372
    nop

    .line 373
    const-string v6, "tee_cached_threat"

    const-string v7, "tee_checked_boot"

    const/4 v10, -0x1

    const-string v11, ""

    const/4 v12, 0x0

    if-eqz v0, :cond_4

    .line 375
    :try_start_0
    invoke-virtual {v0}, Landroid/content/Context;->getContentResolver()Landroid/content/ContentResolver;

    move-result-object v13

    const-string v14, "boot_count"

    invoke-static {v13, v14, v10}, Landroid/provider/Settings$Global;->getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I

    move-result v10

    .line 376
    const-string v13, "tkd_guard_v3_prefs"

    invoke-virtual {v0, v13, v12}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;

    move-result-object v13
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    .line 377
    if-lez v10, :cond_3

    const/4 v0, -0x2

    :try_start_1
    invoke-interface {v13, v7, v0}, Landroid/content/SharedPreferences;->getInt(Ljava/lang/String;I)I

    move-result v0

    if-ne v0, v10, :cond_3

    .line 378
    invoke-interface {v13, v6, v11}, Landroid/content/SharedPreferences;->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    .line 379
    if-eqz v0, :cond_2

    invoke-virtual {v0}, Ljava/lang/String;->length()I

    move-result v14

    if-lez v14, :cond_2

    goto :goto_0

    :cond_2
    move-object v0, v8

    :goto_0
    sput-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    .line 380
    sput-boolean v9, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z

    .line 381
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    return-object v0

    .line 383
    :catchall_0
    move-exception v0

    goto :goto_1

    :catchall_1
    move-exception v0

    move-object v13, v8

    :cond_3
    :goto_1
    goto :goto_2

    .line 373
    :cond_4
    move-object v13, v8

    .line 386
    :goto_2
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    const-string v14, "tkd_att_"

    invoke-virtual {v0, v14}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-static {}, Ljava/lang/System;->nanoTime()J

    move-result-wide v14

    const-wide/32 v16, 0xffff

    and-long v14, v14, v16

    invoke-virtual {v0, v14, v15}, Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v14

    .line 387
    nop

    .line 389
    const/16 v0, 0x10

    :try_start_2
    new-array v0, v0, [B

    .line 390
    new-instance v15, Ljava/security/SecureRandom;

    invoke-direct {v15}, Ljava/security/SecureRandom;-><init>()V

    invoke-virtual {v15, v0}, Ljava/security/SecureRandom;->nextBytes([B)V

    .line 392
    const-string v15, "EC"

    invoke-static {v15, v4}, Ljava/security/KeyPairGenerator;->getInstance(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyPairGenerator;

    move-result-object v15
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_b

    .line 394
    const/16 v16, 0x1

    :try_start_3
    new-instance v9, Landroid/security/keystore/KeyGenParameterSpec$Builder;

    const/16 v17, 0x0

    const/4 v12, 0x4

    invoke-direct {v9, v14, v12}, Landroid/security/keystore/KeyGenParameterSpec$Builder;-><init>(Ljava/lang/String;I)V

    const-string v12, "SHA-256"

    filled-new-array {v12}, [Ljava/lang/String;

    move-result-object v12

    .line 396
    invoke-virtual {v9, v12}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setDigests([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;

    move-result-object v9

    .line 397
    invoke-virtual {v9, v0}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->setAttestationChallenge([B)Landroid/security/keystore/KeyGenParameterSpec$Builder;

    move-result-object v9

    .line 398
    invoke-virtual {v9}, Landroid/security/keystore/KeyGenParameterSpec$Builder;->build()Landroid/security/keystore/KeyGenParameterSpec;

    move-result-object v9

    .line 399
    invoke-virtual {v15, v9}, Ljava/security/KeyPairGenerator;->initialize(Ljava/security/spec/AlgorithmParameterSpec;)V

    .line 400
    invoke-virtual {v15}, Ljava/security/KeyPairGenerator;->generateKeyPair()Ljava/security/KeyPair;

    .line 402
    invoke-static {v4}, Ljava/security/KeyStore;->getInstance(Ljava/lang/String;)Ljava/security/KeyStore;

    move-result-object v4
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_a

    .line 403
    :try_start_4
    invoke-virtual {v4, v8}, Ljava/security/KeyStore;->load(Ljava/security/KeyStore$LoadStoreParameter;)V

    .line 404
    invoke-virtual {v4, v14}, Ljava/security/KeyStore;->getCertificateChain(Ljava/lang/String;)[Ljava/security/cert/Certificate;

    move-result-object v9

    .line 405
    if-eqz v9, :cond_11

    array-length v12, v9

    const/4 v15, 0x2

    if-ge v12, v15, :cond_5

    move-object/from16 v19, v8

    goto/16 :goto_b

    .line 412
    :cond_5
    const/4 v12, 0x0

    :goto_3
    array-length v15, v9

    if-ge v12, v15, :cond_e

    .line 413
    aget-object v15, v9, v12

    instance-of v15, v15, Ljava/security/cert/X509Certificate;

    if-eqz v15, :cond_a

    .line 414
    aget-object v15, v9, v12

    check-cast v15, Ljava/security/cert/X509Certificate;

    .line 415
    invoke-virtual {v15}, Ljava/security/cert/X509Certificate;->getSubjectX500Principal()Ljavax/security/auth/x500/X500Principal;

    move-result-object v18

    if-eqz v18, :cond_6

    invoke-virtual {v15}, Ljava/security/cert/X509Certificate;->getSubjectX500Principal()Ljavax/security/auth/x500/X500Principal;

    move-result-object v18

    invoke-virtual/range {v18 .. v18}, Ljavax/security/auth/x500/X500Principal;->getName()Ljava/lang/String;

    move-result-object v18

    goto :goto_4

    :cond_6
    move-object/from16 v18, v11

    .line 416
    :goto_4
    invoke-virtual {v15}, Ljava/security/cert/X509Certificate;->getIssuerX500Principal()Ljavax/security/auth/x500/X500Principal;

    move-result-object v19

    if-eqz v19, :cond_7

    invoke-virtual {v15}, Ljava/security/cert/X509Certificate;->getIssuerX500Principal()Ljavax/security/auth/x500/X500Principal;

    move-result-object v15

    invoke-virtual {v15}, Ljavax/security/auth/x500/X500Principal;->getName()Ljava/lang/String;

    move-result-object v15
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_9

    goto :goto_5

    :cond_7
    move-object v15, v11

    .line 417
    :goto_5
    move-object/from16 v19, v8

    :try_start_5
    invoke-virtual/range {v18 .. v18}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v8

    .line 418
    invoke-virtual {v15}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v15

    .line 419
    invoke-virtual {v8, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v18

    if-nez v18, :cond_8

    invoke-virtual {v15, v3}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v18

    if-nez v18, :cond_8

    .line 420
    invoke-virtual {v8, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v18

    if-nez v18, :cond_8

    invoke-virtual {v15, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v18

    if-nez v18, :cond_8

    .line 421
    invoke-virtual {v8, v1}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v8

    if-nez v8, :cond_8

    invoke-virtual {v15, v1}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v8

    if-eqz v8, :cond_b

    .line 422
    :cond_8
    const-string v0, "Keystore Software Attestation / Fake Keybox terdeteksi (TEE tidak valid)"

    sput-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    .line 423
    sput-boolean v16, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z

    .line 424
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_8

    .line 454
    if-eqz v4, :cond_9

    .line 455
    :try_start_6
    invoke-virtual {v4, v14}, Ljava/security/KeyStore;->deleteEntry(Ljava/lang/String;)V
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_2

    goto :goto_6

    :catchall_2
    move-exception v0

    .line 424
    :cond_9
    :goto_6
    return-object v1

    .line 413
    :cond_a
    move-object/from16 v19, v8

    .line 427
    :cond_b
    add-int/lit8 v8, v12, 0x1

    :try_start_7
    array-length v15, v9
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_8

    if-ge v8, v15, :cond_d

    .line 429
    :try_start_8
    aget-object v12, v9, v12

    aget-object v15, v9, v8

    invoke-virtual {v15}, Ljava/security/cert/Certificate;->getPublicKey()Ljava/security/PublicKey;

    move-result-object v15

    invoke-virtual {v12, v15}, Ljava/security/cert/Certificate;->verify(Ljava/security/PublicKey;)V
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_3

    .line 434
    goto :goto_8

    .line 430
    :catchall_3
    move-exception v0

    .line 431
    :try_start_9
    const-string v0, "Integritas sertifikat Hardware Attestation tidak valid (TrickyStore / Keybox spoofing)"

    sput-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    .line 432
    sput-boolean v16, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z

    .line 433
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_8

    .line 454
    if-eqz v4, :cond_c

    .line 455
    :try_start_a
    invoke-virtual {v4, v14}, Ljava/security/KeyStore;->deleteEntry(Ljava/lang/String;)V
    :try_end_a
    .catchall {:try_start_a .. :try_end_a} :catchall_4

    goto :goto_7

    :catchall_4
    move-exception v0

    .line 433
    :cond_c
    :goto_7
    return-object v1

    .line 412
    :cond_d
    :goto_8
    move v12, v8

    move-object/from16 v8, v19

    goto/16 :goto_3

    .line 439
    :cond_e
    move-object/from16 v19, v8

    :try_start_b
    aget-object v1, v9, v17

    instance-of v1, v1, Ljava/security/cert/X509Certificate;

    if-eqz v1, :cond_10

    .line 440
    aget-object v1, v9, v17

    check-cast v1, Ljava/security/cert/X509Certificate;

    const-string v2, "1.3.6.1.4.1.11129.2.1.17"

    invoke-virtual {v1, v2}, Ljava/security/cert/X509Certificate;->getExtensionValue(Ljava/lang/String;)[B

    move-result-object v1

    .line 441
    if-eqz v1, :cond_10

    array-length v2, v1

    const/16 v3, 0x8

    if-le v2, v3, :cond_10

    .line 442
    const-string v2, "ro.boot.vbmeta.digest"

    invoke-static {v2}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v2

    .line 443
    sget v3, Landroid/os/Build$VERSION;->SDK_INT:I

    invoke-static {v1, v0, v2, v3}, Lcom/toolkitdev/security/RuntimeGuard;->parseKeyAttestationExtension([B[BLjava/lang/String;I)Ljava/lang/String;

    move-result-object v1

    .line 444
    if-eqz v1, :cond_10

    .line 445
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    .line 446
    sput-boolean v16, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z
    :try_end_b
    .catchall {:try_start_b .. :try_end_b} :catchall_8

    .line 447
    nop

    .line 454
    if-eqz v4, :cond_f

    .line 455
    :try_start_c
    invoke-virtual {v4, v14}, Ljava/security/KeyStore;->deleteEntry(Ljava/lang/String;)V
    :try_end_c
    .catchall {:try_start_c .. :try_end_c} :catchall_5

    goto :goto_9

    :catchall_5
    move-exception v0

    .line 447
    :cond_f
    :goto_9
    return-object v1

    .line 454
    :cond_10
    if-eqz v4, :cond_14

    .line 455
    :goto_a
    :try_start_d
    invoke-virtual {v4, v14}, Ljava/security/KeyStore;->deleteEntry(Ljava/lang/String;)V
    :try_end_d
    .catchall {:try_start_d .. :try_end_d} :catchall_6

    goto/16 :goto_10

    :catchall_6
    move-exception v0

    goto/16 :goto_10

    .line 405
    :cond_11
    move-object/from16 v19, v8

    .line 406
    :goto_b
    :try_start_e
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    const-string v1, "KeyAttestation chain unavailable/short (len="

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    if-nez v9, :cond_12

    const/4 v12, 0x0

    goto :goto_c

    :cond_12
    array-length v12, v9

    :goto_c
    invoke-virtual {v0, v12}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v1, ")"

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {v5, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    .line 407
    sput-boolean v16, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z
    :try_end_e
    .catchall {:try_start_e .. :try_end_e} :catchall_8

    .line 408
    nop

    .line 454
    if-eqz v4, :cond_13

    .line 455
    :try_start_f
    invoke-virtual {v4, v14}, Ljava/security/KeyStore;->deleteEntry(Ljava/lang/String;)V
    :try_end_f
    .catchall {:try_start_f .. :try_end_f} :catchall_7

    goto :goto_d

    :catchall_7
    move-exception v0

    .line 408
    :cond_13
    :goto_d
    return-object v19

    .line 451
    :catchall_8
    move-exception v0

    goto :goto_f

    :catchall_9
    move-exception v0

    move-object/from16 v19, v8

    goto :goto_f

    :catchall_a
    move-exception v0

    move-object/from16 v19, v8

    goto :goto_e

    :catchall_b
    move-exception v0

    move-object/from16 v19, v8

    const/16 v16, 0x1

    :goto_e
    move-object/from16 v4, v19

    .line 452
    :goto_f
    :try_start_10
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V

    const-string v2, "KeyAttestation skipped/failed: "

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/Class;->getSimpleName()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    const-string v2, ": "

    invoke-virtual {v1, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v0

    invoke-virtual {v1, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    invoke-static {v5, v0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_10
    .catchall {:try_start_10 .. :try_end_10} :catchall_d

    .line 454
    if-eqz v4, :cond_14

    .line 455
    goto :goto_a

    .line 458
    :cond_14
    :goto_10
    if-eqz v13, :cond_16

    if-lez v10, :cond_16

    .line 460
    :try_start_11
    invoke-interface {v13}, Landroid/content/SharedPreferences;->edit()Landroid/content/SharedPreferences$Editor;

    move-result-object v0

    .line 461
    invoke-interface {v0, v7, v10}, Landroid/content/SharedPreferences$Editor;->putInt(Ljava/lang/String;I)Landroid/content/SharedPreferences$Editor;

    move-result-object v0

    .line 462
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    if-nez v1, :cond_15

    goto :goto_11

    :cond_15
    sget-object v11, Lcom/toolkitdev/security/RuntimeGuard;->sCachedAttestationThreat:Ljava/lang/String;

    :goto_11
    invoke-interface {v0, v6, v11}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;

    move-result-object v0

    .line 463
    invoke-interface {v0}, Landroid/content/SharedPreferences$Editor;->apply()V
    :try_end_11
    .catchall {:try_start_11 .. :try_end_11} :catchall_c

    goto :goto_12

    .line 464
    :catchall_c
    move-exception v0

    :goto_12
    nop

    .line 466
    :cond_16
    sput-boolean v16, Lcom/toolkitdev/security/RuntimeGuard;->sAttestationChecked:Z

    .line 467
    return-object v19

    .line 454
    :catchall_d
    move-exception v0

    move-object v1, v0

    if-eqz v4, :cond_17

    .line 455
    :try_start_12
    invoke-virtual {v4, v14}, Ljava/security/KeyStore;->deleteEntry(Ljava/lang/String;)V
    :try_end_12
    .catchall {:try_start_12 .. :try_end_12} :catchall_e

    goto :goto_13

    :catchall_e
    move-exception v0

    .line 457
    :cond_17
    :goto_13
    throw v1
.end method

.method public static detectThreat(Landroid/content/Context;)Ljava/lang/String;
    .locals 11

    .line 1263
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v0

    .line 1264
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->ensureNativeLoaded()V

    .line 1265
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->loadEmbeddedConfigOnce(Landroid/content/Context;)V

    .line 1267
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->getEffectivePolicyMask(Landroid/content/Context;)I

    move-result v2

    .line 1268
    const/4 v3, 0x0

    if-nez v2, :cond_0

    .line 1269
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v4

    sub-long/2addr v4, v0

    sput-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sLastScanDurationMs:J

    .line 1270
    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    .line 1271
    return-object v3

    .line 1274
    :cond_0
    new-instance v4, Ljava/util/ArrayList;

    invoke-direct {v4}, Ljava/util/ArrayList;-><init>()V

    .line 1275
    nop

    .line 1276
    nop

    .line 1278
    sget-boolean v5, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z

    const/4 v6, 0x0

    const-string v7, ""

    if-eqz v5, :cond_2

    .line 1280
    :try_start_0
    invoke-static {v2}, Lcom/toolkitdev/security/RuntimeGuard;->nativeScanWithPolicy(I)I

    move-result v5
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    .line 1281
    if-eqz v5, :cond_1

    .line 1282
    :try_start_1
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->nativeScanDetails()Ljava/lang/String;

    move-result-object v7
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    goto :goto_1

    .line 1284
    :catchall_0
    move-exception v8

    goto :goto_0

    :catchall_1
    move-exception v5

    const/4 v5, 0x0

    .line 1285
    :goto_0
    const-string v8, "Integritas modul keamanan native (libtkdguard) terganggu"

    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1286
    :cond_1
    :goto_1
    goto :goto_2

    .line 1288
    :cond_2
    const-string v5, "Pustaka keamanan native (libtkdguard.so) tidak termuat / dimodifikasi"

    invoke-interface {v4, v5}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    const/4 v5, 0x0

    .line 1292
    :goto_2
    sget-boolean v8, Lcom/toolkitdev/security/RuntimeGuard;->sCheckTeeAttestation:Z

    if-eqz v8, :cond_3

    and-int/lit8 v8, v2, 0x8

    if-eqz v8, :cond_3

    .line 1293
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->checkHardwareKeyAttestation(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v8

    .line 1294
    if-eqz v8, :cond_3

    .line 1295
    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1300
    :cond_3
    nop

    .line 1301
    and-int/lit16 v8, v2, 0x8f

    const/4 v9, 0x1

    if-eqz v8, :cond_8

    .line 1302
    and-int/lit16 v8, v5, 0x8f

    if-eqz v8, :cond_4

    const/4 v8, 0x1

    goto :goto_3

    :cond_4
    const/4 v8, 0x0

    .line 1304
    :goto_3
    if-nez v8, :cond_7

    sget-boolean v10, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z

    if-nez v10, :cond_7

    .line 1305
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isDeviceRooted()Z

    move-result v8

    if-nez v8, :cond_6

    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->isMagiskOrRootAppInstalled(Landroid/content/Context;)Z

    move-result v8

    if-eqz v8, :cond_5

    goto :goto_4

    :cond_5
    const/4 v8, 0x0

    goto :goto_5

    :cond_6
    :goto_4
    const/4 v8, 0x1

    .line 1307
    :cond_7
    :goto_5
    if-eqz v8, :cond_8

    .line 1308
    const-string v8, "Perangkat Root / Magisk / KernelSU / APatch / Modul Hide terdeteksi"

    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1313
    :cond_8
    and-int/lit16 v8, v2, 0x200

    if-eqz v8, :cond_9

    and-int/lit16 v8, v5, 0x200

    if-eqz v8, :cond_9

    .line 1314
    const-string v8, "Frida Server / Dynamic Instrumentation aktif terdeteksi (port 27042)"

    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1318
    :cond_9
    and-int/lit16 v8, v2, 0x100

    if-eqz v8, :cond_a

    and-int/lit16 v8, v5, 0x100

    if-eqz v8, :cond_a

    .line 1319
    const-string v8, "Injeksi Memori / Zygisk / Shamiko / LSPlant Inline Hook terdeteksi pada pustaka sistem"

    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1321
    :cond_a
    and-int/lit8 v8, v2, 0x10

    if-eqz v8, :cond_d

    .line 1322
    and-int/lit8 v8, v5, 0x10

    if-eqz v8, :cond_b

    const/4 v8, 0x1

    goto :goto_6

    :cond_b
    const/4 v8, 0x0

    .line 1323
    :goto_6
    if-nez v8, :cond_c

    sget-boolean v10, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z

    if-nez v10, :cond_c

    .line 1324
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isHookFrameworkDetected()Z

    move-result v8

    .line 1326
    :cond_c
    if-eqz v8, :cond_d

    .line 1327
    const-string v8, "Framework Hooking (Frida / LSPosed / Zygisk / Xposed / Hide Module) terdeteksi"

    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1332
    :cond_d
    and-int/lit8 v8, v2, 0x40

    if-eqz v8, :cond_10

    .line 1333
    and-int/lit8 v8, v5, 0x40

    if-nez v8, :cond_f

    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isEmulatorDetected()Z

    move-result v8

    if-eqz v8, :cond_e

    goto :goto_7

    :cond_e
    const/4 v8, 0x0

    goto :goto_8

    :cond_f
    :goto_7
    const/4 v8, 0x1

    .line 1334
    :goto_8
    if-eqz v8, :cond_10

    .line 1335
    const-string v8, "Lingkungan Emulator / Virtual Device terdeteksi"

    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1340
    :cond_10
    and-int/lit8 v8, v2, 0x20

    if-eqz v8, :cond_13

    .line 1341
    and-int/lit8 v8, v5, 0x20

    if-nez v8, :cond_12

    .line 1342
    invoke-static {}, Landroid/os/Debug;->isDebuggerConnected()Z

    move-result v8

    if-nez v8, :cond_12

    .line 1343
    invoke-static {}, Landroid/os/Debug;->waitingForDebugger()Z

    move-result v8

    if-eqz v8, :cond_11

    goto :goto_9

    :cond_11
    const/4 v9, 0x0

    goto :goto_a

    :cond_12
    :goto_9
    nop

    .line 1344
    :goto_a
    if-eqz v9, :cond_13

    .line 1345
    const-string v8, "Debugger / Tracer aktif terdeteksi pada proses aplikasi"

    invoke-interface {v4, v8}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1350
    :cond_13
    and-int/lit16 v8, v2, 0x400

    if-eqz v8, :cond_15

    .line 1351
    and-int/lit16 v5, v5, 0x400

    if-nez v5, :cond_14

    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->isUsbDebuggingEnabled(Landroid/content/Context;)Z

    move-result v5

    if-eqz v5, :cond_15

    .line 1352
    :cond_14
    const-string v5, "USB Debugging (ADB) aktif \u2014 diblokir oleh kebijakan keamanan aplikasi"

    invoke-interface {v4, v5}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1357
    :cond_15
    and-int/lit16 v2, v2, 0x800

    if-eqz v2, :cond_16

    .line 1358
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->isDeveloperOptionsEnabled(Landroid/content/Context;)Z

    move-result p0

    if-eqz p0, :cond_16

    .line 1359
    const-string p0, "Developer Options aktif \u2014 diblokir oleh kebijakan keamanan aplikasi"

    invoke-interface {v4, p0}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 1363
    :cond_16
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v8

    sub-long/2addr v8, v0

    sput-wide v8, Lcom/toolkitdev/security/RuntimeGuard;->sLastScanDurationMs:J

    .line 1365
    invoke-interface {v4}, Ljava/util/List;->isEmpty()Z

    move-result p0

    if-eqz p0, :cond_17

    .line 1366
    sput-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    .line 1367
    return-object v3

    .line 1370
    :cond_17
    new-instance p0, Ljava/lang/StringBuilder;

    invoke-direct {p0}, Ljava/lang/StringBuilder;-><init>()V

    .line 1371
    nop

    :goto_b
    invoke-interface {v4}, Ljava/util/List;->size()I

    move-result v0

    if-ge v6, v0, :cond_19

    .line 1372
    if-lez v6, :cond_18

    const-string v0, "\n\u2022 "

    invoke-virtual {p0, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    .line 1373
    :cond_18
    invoke-interface {v4, v6}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object v0

    check-cast v0, Ljava/lang/String;

    invoke-virtual {p0, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    .line 1371
    add-int/lit8 v6, v6, 0x1

    goto :goto_b

    .line 1375
    :cond_19
    if-eqz v7, :cond_1a

    invoke-virtual {v7}, Ljava/lang/String;->length()I

    move-result v0

    if-lez v0, :cond_1a

    .line 1376
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    const-string v1, "Native diagnostics: "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    const-string v1, "ToolKitDevGuard"

    invoke-static {v1, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    .line 1378
    :cond_1a
    invoke-virtual {p0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    sput-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    .line 1379
    sget-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    return-object p0
.end method

.method public static enforceSecurity(Landroid/content/Context;)V
    .locals 1

    .line 1477
    const/4 v0, 0x1

    invoke-static {p0, v0}, Lcom/toolkitdev/security/RuntimeGuard;->scheduleAsyncSecurityCheck(Landroid/content/Context;Z)V

    .line 1478
    return-void
.end method

.method private static ensureFrameMetricsThread()V
    .locals 4

    .line 1050
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsHandler:Landroid/os/Handler;

    if-eqz v0, :cond_0

    return-void

    .line 1051
    :cond_0
    const-class v0, Lcom/toolkitdev/security/RuntimeGuard;

    monitor-enter v0

    .line 1052
    :try_start_0
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsHandler:Landroid/os/Handler;

    if-nez v1, :cond_1

    .line 1053
    new-instance v1, Landroid/os/HandlerThread;

    const-string v2, "tkd-perf-metrics"

    const/16 v3, 0xa

    invoke-direct {v1, v2, v3}, Landroid/os/HandlerThread;-><init>(Ljava/lang/String;I)V

    .line 1054
    const/4 v2, 0x1

    invoke-virtual {v1, v2}, Landroid/os/HandlerThread;->setDaemon(Z)V

    .line 1055
    invoke-virtual {v1}, Landroid/os/HandlerThread;->start()V

    .line 1056
    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsThread:Landroid/os/HandlerThread;

    .line 1057
    new-instance v2, Landroid/os/Handler;

    invoke-virtual {v1}, Landroid/os/HandlerThread;->getLooper()Landroid/os/Looper;

    move-result-object v1

    invoke-direct {v2, v1}, Landroid/os/Handler;-><init>(Landroid/os/Looper;)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sFrameMetricsHandler:Landroid/os/Handler;

    .line 1059
    :cond_1
    monitor-exit v0

    .line 1060
    return-void

    .line 1059
    :catchall_0
    move-exception v1

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    throw v1
.end method

.method private static declared-synchronized ensureNativeLoaded()V
    .locals 5

    const-class v0, Lcom/toolkitdev/security/RuntimeGuard;

    monitor-enter v0

    .line 187
    :try_start_0
    sget-boolean v1, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoadAttempted:Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    if-eqz v1, :cond_0

    monitor-exit v0

    return-void

    .line 188
    :cond_0
    const/4 v1, 0x1

    :try_start_1
    sput-boolean v1, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoadAttempted:Z
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    .line 190
    :try_start_2
    const-string v2, "tkdguard"

    invoke-static {v2}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V

    .line 191
    sput-boolean v1, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    .line 195
    goto :goto_0

    .line 192
    :catchall_0
    move-exception v1

    .line 193
    const/4 v2, 0x0

    :try_start_3
    sput-boolean v2, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z

    .line 194
    const-string v2, "ToolKitDevGuard"

    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V

    const-string v4, "Native guard load failed: "

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {v1}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v3, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    invoke-static {v2, v1}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    .line 196
    :goto_0
    monitor-exit v0

    return-void

    .line 186
    :catchall_1
    move-exception v1

    :try_start_4
    monitor-exit v0
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_1

    throw v1
.end method

.method private static fetchRemotePolicySync(Landroid/content/Context;)V
    .locals 9

    .line 1010
    const-string v0, "?"

    const-string v1, "UTF-8"

    if-eqz p0, :cond_7

    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sRemotePolicyUrl:Ljava/lang/String;

    if-eqz v2, :cond_7

    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sRemotePolicyUrl:Ljava/lang/String;

    invoke-virtual {v2}, Ljava/lang/String;->length()I

    move-result v2

    const/16 v3, 0x8

    if-ge v2, v3, :cond_0

    goto/16 :goto_4

    .line 1011
    :cond_0
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v2

    .line 1012
    sget-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sLastRemoteFetchElapsedMs:J

    const-wide/16 v6, 0x0

    cmp-long v8, v4, v6

    if-lez v8, :cond_1

    sget-wide v4, Lcom/toolkitdev/security/RuntimeGuard;->sLastRemoteFetchElapsedMs:J

    sub-long v4, v2, v4

    const-wide/32 v6, 0xdbba0

    cmp-long v8, v4, v6

    if-gez v8, :cond_1

    return-void

    .line 1013
    :cond_1
    sput-wide v2, Lcom/toolkitdev/security/RuntimeGuard;->sLastRemoteFetchElapsedMs:J

    .line 1014
    nop

    .line 1016
    const/4 v2, 0x0

    :try_start_0
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->getDeviceHash(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v3

    .line 1017
    sget-object v4, Lcom/toolkitdev/security/RuntimeGuard;->sRemotePolicyUrl:Ljava/lang/String;

    invoke-virtual {v4, v0}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v4

    if-eqz v4, :cond_2

    const-string v0, "&"

    .line 1018
    :cond_2
    new-instance v4, Ljava/lang/StringBuilder;

    invoke-direct {v4}, Ljava/lang/StringBuilder;-><init>()V

    sget-object v5, Lcom/toolkitdev/security/RuntimeGuard;->sRemotePolicyUrl:Ljava/lang/String;

    invoke-virtual {v4, v5}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v4

    invoke-virtual {v4, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v4, "device_hash="

    invoke-virtual {v0, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    .line 1019
    invoke-static {v3, v1}, Ljava/net/URLEncoder;->encode(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v3

    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v3, "&user_id="

    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    .line 1020
    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    if-nez v3, :cond_3

    const-string v3, ""

    goto :goto_0

    :cond_3
    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    :goto_0
    invoke-static {v3, v1}, Ljava/net/URLEncoder;->encode(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v3

    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v3, "&pkg="

    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    .line 1021
    invoke-virtual {p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;

    move-result-object v3

    invoke-static {v3, v1}, Ljava/net/URLEncoder;->encode(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v3

    invoke-virtual {v0, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    .line 1022
    new-instance v3, Ljava/net/URL;

    invoke-direct {v3, v0}, Ljava/net/URL;-><init>(Ljava/lang/String;)V

    invoke-virtual {v3}, Ljava/net/URL;->openConnection()Ljava/net/URLConnection;

    move-result-object v0

    check-cast v0, Ljava/net/HttpURLConnection;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_1

    .line 1023
    :try_start_1
    const-string v2, "GET"

    invoke-virtual {v0, v2}, Ljava/net/HttpURLConnection;->setRequestMethod(Ljava/lang/String;)V

    .line 1024
    const/16 v2, 0x7d0

    invoke-virtual {v0, v2}, Ljava/net/HttpURLConnection;->setConnectTimeout(I)V

    .line 1025
    invoke-virtual {v0, v2}, Ljava/net/HttpURLConnection;->setReadTimeout(I)V

    .line 1026
    const/4 v2, 0x0

    invoke-virtual {v0, v2}, Ljava/net/HttpURLConnection;->setUseCaches(Z)V

    .line 1027
    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getResponseCode()I

    move-result v3

    const/16 v4, 0xc8

    if-ne v3, v4, :cond_5

    .line 1028
    new-instance v3, Ljava/io/BufferedReader;

    new-instance v4, Ljava/io/InputStreamReader;

    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->getInputStream()Ljava/io/InputStream;

    move-result-object v5

    invoke-direct {v4, v5, v1}, Ljava/io/InputStreamReader;-><init>(Ljava/io/InputStream;Ljava/lang/String;)V

    invoke-direct {v3, v4}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    .line 1029
    new-instance v1, Ljava/lang/StringBuilder;

    invoke-direct {v1}, Ljava/lang/StringBuilder;-><init>()V

    .line 1031
    :goto_1
    invoke-virtual {v3}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v4

    if-eqz v4, :cond_4

    invoke-virtual {v1, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    goto :goto_1

    .line 1032
    :cond_4
    invoke-virtual {v3}, Ljava/io/BufferedReader;->close()V

    .line 1033
    invoke-virtual {v1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    .line 1034
    const-string v3, "{"

    invoke-virtual {v1, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v3

    if-eqz v3, :cond_5

    .line 1035
    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->applyPolicyJson(Ljava/lang/String;)V

    .line 1036
    const-string v3, "tkd_guard_v3_prefs"

    invoke-virtual {p0, v3, v2}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;

    move-result-object p0

    .line 1037
    invoke-interface {p0}, Landroid/content/SharedPreferences;->edit()Landroid/content/SharedPreferences$Editor;

    move-result-object p0

    const-string v2, "remote_policy_json"

    invoke-interface {p0, v2, v1}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;

    move-result-object p0

    invoke-interface {p0}, Landroid/content/SharedPreferences$Editor;->apply()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    .line 1043
    :cond_5
    if-eqz v0, :cond_6

    invoke-virtual {v0}, Ljava/net/HttpURLConnection;->disconnect()V

    goto :goto_3

    .line 1040
    :catchall_0
    move-exception p0

    move-object v2, v0

    goto :goto_2

    :catchall_1
    move-exception p0

    .line 1043
    :goto_2
    if-eqz v2, :cond_6

    invoke-virtual {v2}, Ljava/net/HttpURLConnection;->disconnect()V

    .line 1045
    :cond_6
    :goto_3
    return-void

    .line 1010
    :cond_7
    :goto_4
    return-void
.end method

.method private static fileExists(Ljava/lang/String;)Z
    .locals 1

    .line 208
    :try_start_0
    new-instance v0, Ljava/io/File;

    invoke-direct {v0, p0}, Ljava/io/File;-><init>(Ljava/lang/String;)V

    invoke-virtual {v0}, Ljava/io/File;->exists()Z

    move-result p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return p0

    .line 209
    :catchall_0
    move-exception p0

    .line 210
    const/4 p0, 0x0

    return p0
.end method

.method public static getDeviceHash(Landroid/content/Context;)Ljava/lang/String;
    .locals 3

    .line 836
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sDeviceHash:Ljava/lang/String;

    if-eqz v0, :cond_0

    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sDeviceHash:Ljava/lang/String;

    invoke-virtual {v0}, Ljava/lang/String;->length()I

    move-result v0

    if-lez v0, :cond_0

    sget-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sDeviceHash:Ljava/lang/String;

    return-object p0

    .line 837
    :cond_0
    const-string v0, ""

    if-nez p0, :cond_1

    return-object v0

    .line 839
    :cond_1
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getContentResolver()Landroid/content/ContentResolver;

    move-result-object p0

    const-string v1, "android_id"

    invoke-static {p0, v1}, Landroid/provider/Settings$Secure;->getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p0

    .line 840
    if-nez p0, :cond_2

    move-object p0, v0

    .line 841
    :cond_2
    invoke-virtual {p0}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v1

    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sRawAndroidId:Ljava/lang/String;

    .line 842
    const-string v1, "SHA-256"

    invoke-static {v1}, Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;

    move-result-object v1

    .line 843
    const-string v2, "UTF-8"

    invoke-virtual {p0, v2}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object p0

    invoke-virtual {v1, p0}, Ljava/security/MessageDigest;->digest([B)[B

    move-result-object p0

    .line 844
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->toHexLower([B)Ljava/lang/String;

    move-result-object p0

    sput-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sDeviceHash:Ljava/lang/String;

    .line 845
    sget-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sDeviceHash:Ljava/lang/String;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-object p0

    .line 846
    :catchall_0
    move-exception p0

    .line 847
    return-object v0
.end method

.method private static getEffectivePolicyMask(Landroid/content/Context;)I
    .locals 1

    .line 873
    sget v0, Lcom/toolkitdev/security/RuntimeGuard;->sPolicyMask:I

    .line 874
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->isCurrentDeviceOrUserWhitelisted(Landroid/content/Context;)Z

    move-result p0

    if-eqz p0, :cond_0

    .line 875
    sget p0, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistAllowMask:I

    not-int p0, p0

    and-int/2addr v0, p0

    .line 877
    :cond_0
    return v0
.end method

.method private static getGuardExecutor()Ljava/util/concurrent/ExecutorService;
    .locals 2

    .line 161
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sGuardExecutor:Ljava/util/concurrent/ExecutorService;

    if-eqz v0, :cond_0

    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sGuardExecutor:Ljava/util/concurrent/ExecutorService;

    return-object v0

    .line 162
    :cond_0
    const-class v0, Lcom/toolkitdev/security/RuntimeGuard;

    monitor-enter v0

    .line 163
    :try_start_0
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sGuardExecutor:Ljava/util/concurrent/ExecutorService;

    if-nez v1, :cond_1

    .line 164
    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$1;

    invoke-direct {v1}, Lcom/toolkitdev/security/RuntimeGuard$1;-><init>()V

    invoke-static {v1}, Ljava/util/concurrent/Executors;->newSingleThreadExecutor(Ljava/util/concurrent/ThreadFactory;)Ljava/util/concurrent/ExecutorService;

    move-result-object v1

    sput-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sGuardExecutor:Ljava/util/concurrent/ExecutorService;

    .line 182
    :cond_1
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sGuardExecutor:Ljava/util/concurrent/ExecutorService;

    monitor-exit v0

    return-object v1

    .line 183
    :catchall_0
    move-exception v1

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    throw v1
.end method

.method public static getPerfSnapshotJson(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;
    .locals 23

    .line 1164
    nop

    .line 1165
    nop

    .line 1166
    nop

    .line 1167
    :try_start_0
    sget-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    const/4 v1, 0x1

    const/4 v2, 0x0

    const-wide/16 v3, 0x0

    if-eqz v0, :cond_1

    .line 1169
    :try_start_1
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->nativeReadPerfSnapshot()Ljava/lang/String;

    move-result-object v0

    .line 1170
    if-eqz v0, :cond_0

    invoke-virtual {v0}, Ljava/lang/String;->length()I

    move-result v5

    if-lez v5, :cond_0

    .line 1171
    const-string v5, ","

    invoke-virtual {v0, v5}, Ljava/lang/String;->split(Ljava/lang/String;)[Ljava/lang/String;

    move-result-object v0

    .line 1172
    array-length v5, v0

    const/4 v6, 0x3

    if-lt v5, v6, :cond_0

    .line 1173
    aget-object v5, v0, v2

    invoke-virtual {v5}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v5

    invoke-static {v5}, Ljava/lang/Long;->parseLong(Ljava/lang/String;)J

    move-result-wide v5
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    .line 1174
    :try_start_2
    aget-object v7, v0, v1

    invoke-virtual {v7}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v7

    invoke-static {v7}, Ljava/lang/Long;->parseLong(Ljava/lang/String;)J

    move-result-wide v7
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_1

    .line 1175
    const/4 v9, 0x2

    :try_start_3
    aget-object v0, v0, v9

    invoke-virtual {v0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v0

    invoke-static {v0}, Ljava/lang/Long;->parseLong(Ljava/lang/String;)J

    move-result-wide v3
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_0

    move-wide/from16 v21, v5

    move-wide v5, v3

    move-wide/from16 v3, v21

    goto :goto_0

    .line 1178
    :catchall_0
    move-exception v0

    goto :goto_1

    :catchall_1
    move-exception v0

    move-wide v7, v3

    goto :goto_1

    :cond_0
    move-wide v5, v3

    move-wide v7, v5

    :goto_0
    goto :goto_2

    :catchall_2
    move-exception v0

    move-wide v5, v3

    move-wide v7, v5

    :goto_1
    move-wide/from16 v21, v5

    move-wide v5, v3

    move-wide/from16 v3, v21

    goto :goto_2

    .line 1167
    :cond_1
    move-wide v5, v3

    move-wide v7, v5

    .line 1181
    :goto_2
    :try_start_4
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;

    move-result-object v0

    .line 1182
    invoke-virtual {v0}, Ljava/lang/Runtime;->totalMemory()J

    move-result-wide v9

    invoke-virtual {v0}, Ljava/lang/Runtime;->freeMemory()J

    move-result-wide v11

    sub-long/2addr v9, v11

    const-wide/32 v11, 0x100000

    div-long/2addr v9, v11

    .line 1183
    invoke-virtual {v0}, Ljava/lang/Runtime;->maxMemory()J

    move-result-wide v13

    div-long/2addr v13, v11

    .line 1184
    sget-object v11, Lcom/toolkitdev/security/RuntimeGuard;->sTotalFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    invoke-virtual {v11}, Ljava/util/concurrent/atomic/AtomicInteger;->get()I

    move-result v11

    .line 1185
    sget-object v12, Lcom/toolkitdev/security/RuntimeGuard;->sJankFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    invoke-virtual {v12}, Ljava/util/concurrent/atomic/AtomicInteger;->get()I

    move-result v12

    .line 1186
    sget-object v15, Lcom/toolkitdev/security/RuntimeGuard;->sFrozenFrames:Ljava/util/concurrent/atomic/AtomicInteger;

    invoke-virtual {v15}, Ljava/util/concurrent/atomic/AtomicInteger;->get()I

    move-result v15

    .line 1187
    if-lez v11, :cond_2

    int-to-double v1, v12

    const-wide v16, 0x40c3880000000000L    # 10000.0

    mul-double v1, v1, v16

    move-object/from16 v16, v0

    move-wide/from16 v17, v1

    int-to-double v0, v11

    div-double v1, v17, v0

    invoke-static {v1, v2}, Ljava/lang/Math;->round(D)J

    move-result-wide v0

    long-to-double v0, v0

    const-wide/high16 v17, 0x4059000000000000L    # 100.0

    div-double v0, v0, v17

    goto :goto_3

    :cond_2
    move-object/from16 v16, v0

    const-wide/16 v0, 0x0

    .line 1189
    :goto_3
    new-instance v2, Lorg/json/JSONObject;

    invoke-direct {v2}, Lorg/json/JSONObject;-><init>()V

    .line 1190
    move-wide/from16 v17, v5

    const-string v5, "event"

    if-nez p1, :cond_3

    const-string v6, "snapshot"

    goto :goto_4

    :cond_3
    move-object/from16 v6, p1

    :goto_4
    invoke-virtual {v2, v5, v6}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;

    .line 1191
    const-string v5, "package_name"
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_3

    const-string v6, ""

    if-eqz p0, :cond_4

    :try_start_5
    invoke-virtual/range {p0 .. p0}, Landroid/content/Context;->getPackageName()Ljava/lang/String;

    move-result-object v19

    move-object/from16 p1, v6

    move-object/from16 v6, v19

    goto :goto_5

    :cond_4
    move-object/from16 p1, v6

    :goto_5
    invoke-virtual {v2, v5, v6}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;

    .line 1192
    const-string v5, "device_model"

    new-instance v6, Ljava/lang/StringBuilder;

    invoke-direct {v6}, Ljava/lang/StringBuilder;-><init>()V

    move-wide/from16 v19, v7

    sget-object v7, Landroid/os/Build;->MANUFACTURER:Ljava/lang/String;

    invoke-virtual {v6, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v6

    const-string v7, " "

    invoke-virtual {v6, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v6

    sget-object v7, Landroid/os/Build;->MODEL:Ljava/lang/String;

    invoke-virtual {v6, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v6

    invoke-virtual {v6}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v6

    invoke-virtual {v2, v5, v6}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;

    .line 1193
    const-string v5, "android_api"

    sget v6, Landroid/os/Build$VERSION;->SDK_INT:I

    invoke-virtual {v2, v5, v6}, Lorg/json/JSONObject;->put(Ljava/lang/String;I)Lorg/json/JSONObject;

    .line 1194
    const-string v5, "device_hash"

    invoke-static/range {p0 .. p0}, Lcom/toolkitdev/security/RuntimeGuard;->getDeviceHash(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v6

    invoke-virtual {v2, v5, v6}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;

    .line 1195
    const-string v5, "user_id"

    sget-object v6, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    if-nez v6, :cond_5

    move-object/from16 v6, p1

    goto :goto_6

    :cond_5
    sget-object v6, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    :goto_6
    invoke-virtual {v2, v5, v6}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;

    .line 1196
    const-string v5, "cold_start_ms"

    sget-wide v6, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartMs:J

    invoke-virtual {v2, v5, v6, v7}, Lorg/json/JSONObject;->put(Ljava/lang/String;J)Lorg/json/JSONObject;

    .line 1197
    const-string v5, "guard_init_ms"

    sget-wide v6, Lcom/toolkitdev/security/RuntimeGuard;->sGuardInitMainThreadMs:J

    invoke-virtual {v2, v5, v6, v7}, Lorg/json/JSONObject;->put(Ljava/lang/String;J)Lorg/json/JSONObject;

    .line 1198
    const-string v5, "guard_scan_ms"

    sget-wide v6, Lcom/toolkitdev/security/RuntimeGuard;->sLastScanDurationMs:J

    invoke-virtual {v2, v5, v6, v7}, Lorg/json/JSONObject;->put(Ljava/lang/String;J)Lorg/json/JSONObject;

    .line 1199
    const-string v5, "rss_mb"

    long-to-double v3, v3

    const-wide/high16 v6, 0x4090000000000000L    # 1024.0

    div-double/2addr v3, v6

    const-wide/high16 v6, 0x4024000000000000L    # 10.0

    mul-double v3, v3, v6

    invoke-static {v3, v4}, Ljava/lang/Math;->round(D)J

    move-result-wide v3

    long-to-double v3, v3

    div-double/2addr v3, v6

    invoke-virtual {v2, v5, v3, v4}, Lorg/json/JSONObject;->put(Ljava/lang/String;D)Lorg/json/JSONObject;

    .line 1200
    const-string v3, "heap_used_mb"

    invoke-virtual {v2, v3, v9, v10}, Lorg/json/JSONObject;->put(Ljava/lang/String;J)Lorg/json/JSONObject;

    .line 1201
    const-string v3, "heap_max_mb"

    invoke-virtual {v2, v3, v13, v14}, Lorg/json/JSONObject;->put(Ljava/lang/String;J)Lorg/json/JSONObject;

    .line 1202
    const-string v3, "ram_total_mb"

    const-wide/16 v4, 0x400

    div-long v7, v19, v4

    invoke-virtual {v2, v3, v7, v8}, Lorg/json/JSONObject;->put(Ljava/lang/String;J)Lorg/json/JSONObject;

    .line 1203
    const-string v3, "ram_avail_mb"

    div-long v5, v17, v4

    invoke-virtual {v2, v3, v5, v6}, Lorg/json/JSONObject;->put(Ljava/lang/String;J)Lorg/json/JSONObject;

    .line 1204
    const-string v3, "cpu_cores"

    invoke-virtual/range {v16 .. v16}, Ljava/lang/Runtime;->availableProcessors()I

    move-result v4

    invoke-virtual {v2, v3, v4}, Lorg/json/JSONObject;->put(Ljava/lang/String;I)Lorg/json/JSONObject;

    .line 1205
    const-string v3, "total_frames"

    invoke-virtual {v2, v3, v11}, Lorg/json/JSONObject;->put(Ljava/lang/String;I)Lorg/json/JSONObject;

    .line 1206
    const-string v3, "jank_frames"

    invoke-virtual {v2, v3, v12}, Lorg/json/JSONObject;->put(Ljava/lang/String;I)Lorg/json/JSONObject;

    .line 1207
    const-string v3, "frozen_frames"

    invoke-virtual {v2, v3, v15}, Lorg/json/JSONObject;->put(Ljava/lang/String;I)Lorg/json/JSONObject;

    .line 1208
    const-string v3, "jank_rate_pct"

    invoke-virtual {v2, v3, v0, v1}, Lorg/json/JSONObject;->put(Ljava/lang/String;D)Lorg/json/JSONObject;

    .line 1209
    const-string v0, "thermal_status"

    invoke-static/range {p0 .. p0}, Lcom/toolkitdev/security/RuntimeGuard;->getThermalStateString(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v2, v0, v1}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;

    .line 1210
    const-string v0, "policy_mask"

    sget v1, Lcom/toolkitdev/security/RuntimeGuard;->sPolicyMask:I

    invoke-virtual {v2, v0, v1}, Lorg/json/JSONObject;->put(Ljava/lang/String;I)Lorg/json/JSONObject;

    .line 1211
    const-string v0, "enforcement_mode"

    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sEnforcementMode:Ljava/lang/String;

    invoke-virtual {v2, v0, v1}, Lorg/json/JSONObject;->put(Ljava/lang/String;Ljava/lang/Object;)Lorg/json/JSONObject;

    .line 1212
    const-string v0, "threat_detected"

    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    if-eqz v1, :cond_6

    const/4 v1, 0x1

    goto :goto_7

    :cond_6
    const/4 v1, 0x0

    :goto_7
    invoke-virtual {v2, v0, v1}, Lorg/json/JSONObject;->put(Ljava/lang/String;Z)Lorg/json/JSONObject;

    .line 1213
    invoke-virtual {v2}, Lorg/json/JSONObject;->toString()Ljava/lang/String;

    move-result-object v0
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_3

    return-object v0

    .line 1214
    :catchall_3
    move-exception v0

    .line 1215
    const-string v0, "{}"

    return-object v0
.end method

.method private static getProp(Ljava/lang/String;)Ljava/lang/String;
    .locals 3

    .line 225
    sget-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z

    if-eqz v0, :cond_1

    .line 227
    :try_start_0
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->nativeGetProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    .line 228
    if-eqz v0, :cond_0

    invoke-virtual {v0}, Ljava/lang/String;->length()I

    move-result v1

    if-lez v1, :cond_0

    invoke-virtual {v0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-object p0

    .line 229
    :catchall_0
    move-exception v0

    :cond_0
    nop

    .line 231
    :cond_1
    nop

    .line 233
    const/4 v0, 0x0

    :try_start_1
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;

    move-result-object v1

    const-string v2, "getprop"

    filled-new-array {v2, p0}, [Ljava/lang/String;

    move-result-object p0

    invoke-virtual {v1, p0}, Ljava/lang/Runtime;->exec([Ljava/lang/String;)Ljava/lang/Process;

    move-result-object p0

    .line 234
    new-instance v1, Ljava/io/BufferedReader;

    new-instance v2, Ljava/io/InputStreamReader;

    invoke-virtual {p0}, Ljava/lang/Process;->getInputStream()Ljava/io/InputStream;

    move-result-object p0

    invoke-direct {v2, p0}, Ljava/io/InputStreamReader;-><init>(Ljava/io/InputStream;)V

    invoke-direct {v1, v2}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_4

    .line 235
    :try_start_2
    invoke-virtual {v1}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object p0

    .line 236
    if-eqz p0, :cond_2

    invoke-virtual {p0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object p0
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_3

    .line 239
    nop

    .line 240
    :try_start_3
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    goto :goto_0

    :catchall_1
    move-exception v0

    .line 236
    :goto_0
    return-object p0

    .line 239
    :cond_2
    nop

    .line 240
    :try_start_4
    invoke-virtual {v1}, Ljava/io/BufferedReader;->close()V

    goto :goto_2

    :catchall_2
    move-exception p0

    goto :goto_2

    .line 237
    :catchall_3
    move-exception p0

    move-object v0, v1

    goto :goto_1

    :catchall_4
    move-exception p0

    .line 239
    :goto_1
    if-eqz v0, :cond_3

    .line 240
    invoke-virtual {v0}, Ljava/io/BufferedReader;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_2

    .line 243
    :cond_3
    :goto_2
    const-string p0, ""

    return-object p0
.end method

.method private static getThermalStateString(Landroid/content/Context;)Ljava/lang/String;
    .locals 5

    .line 1143
    const-string v0, "unknown"

    if-eqz p0, :cond_6

    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v2, 0x1d

    if-ge v1, v2, :cond_0

    goto :goto_0

    .line 1145
    :cond_0
    :try_start_0
    const-string v1, "power"

    invoke-virtual {p0, v1}, Landroid/content/Context;->getSystemService(Ljava/lang/String;)Ljava/lang/Object;

    move-result-object p0

    check-cast p0, Landroid/os/PowerManager;

    .line 1146
    if-eqz p0, :cond_5

    .line 1147
    invoke-virtual {p0}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v1

    const-string v2, "getCurrentThermalStatus"

    const/4 v3, 0x0

    new-array v4, v3, [Ljava/lang/Class;

    invoke-virtual {v1, v2, v4}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v1

    .line 1148
    new-array v2, v3, [Ljava/lang/Object;

    invoke-virtual {v1, p0, v2}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p0

    .line 1149
    instance-of v1, p0, Ljava/lang/Integer;

    if-eqz v1, :cond_5

    .line 1150
    check-cast p0, Ljava/lang/Integer;

    invoke-virtual {p0}, Ljava/lang/Integer;->intValue()I

    move-result p0

    .line 1151
    if-nez p0, :cond_1

    const-string p0, "nominal"

    return-object p0

    .line 1152
    :cond_1
    const/4 v1, 0x1

    if-ne p0, v1, :cond_2

    const-string p0, "light"

    return-object p0

    .line 1153
    :cond_2
    const/4 v1, 0x2

    if-ne p0, v1, :cond_3

    const-string p0, "moderate"

    return-object p0

    .line 1154
    :cond_3
    const/4 v1, 0x3

    if-ne p0, v1, :cond_4

    const-string p0, "severe"

    return-object p0

    .line 1155
    :cond_4
    const/4 v1, 0x4

    if-lt p0, v1, :cond_5

    const-string p0, "critical"
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    return-object p0

    .line 1158
    :catchall_0
    move-exception p0

    :cond_5
    nop

    .line 1159
    return-object v0

    .line 1143
    :cond_6
    :goto_0
    return-object v0
.end method

.method private static handleThreatResult(Landroid/content/Context;Ljava/lang/String;Z)V
    .locals 2

    .line 1544
    if-nez p1, :cond_0

    return-void

    .line 1546
    :cond_0
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    const-string v1, "SECURITY TRIGGERED [mode="

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sEnforcementMode:Ljava/lang/String;

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v1, "]: "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v0

    const-string v1, "ToolKitDevGuard"

    invoke-static {v1, v0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    .line 1547
    const-string v0, "threat_detected"

    invoke-static {p0, v0}, Lcom/toolkitdev/security/RuntimeGuard;->scheduleTelemetryPush(Landroid/content/Context;Ljava/lang/String;)V

    .line 1549
    const-string v0, "monitor"

    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sEnforcementMode:Ljava/lang/String;

    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :cond_1

    .line 1550
    return-void

    .line 1552
    :cond_1
    const-string v0, "warn"

    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sEnforcementMode:Ljava/lang/String;

    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    const/4 v1, 0x1

    if-eqz v0, :cond_3

    .line 1553
    if-eqz p0, :cond_2

    .line 1555
    :try_start_0
    new-instance p2, Ljava/lang/StringBuilder;

    invoke-direct {p2}, Ljava/lang/StringBuilder;-><init>()V

    const-string v0, "\u26a0\ufe0f Peringatan Keamanan: "

    invoke-virtual {p2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p2

    invoke-virtual {p2, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {p0, p1, v1}, Landroid/widget/Toast;->makeText(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;

    move-result-object p0

    invoke-virtual {p0}, Landroid/widget/Toast;->show()V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    .line 1556
    :catchall_0
    move-exception p0

    :goto_0
    nop

    .line 1558
    :cond_2
    return-void

    .line 1561
    :cond_3
    instance-of v0, p0, Landroid/app/Activity;

    if-eqz v0, :cond_7

    .line 1562
    check-cast p0, Landroid/app/Activity;

    .line 1563
    invoke-static {p0, p1}, Lcom/toolkitdev/security/RuntimeGuard;->lockActivitySurface(Landroid/app/Activity;Ljava/lang/String;)V

    .line 1564
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->scheduleFailsafeKill(Landroid/app/Activity;)V

    .line 1566
    if-eqz p2, :cond_6

    invoke-virtual {p0}, Landroid/app/Activity;->isFinishing()Z

    move-result p2

    if-eqz p2, :cond_4

    goto :goto_1

    .line 1569
    :cond_4
    invoke-static {p0}, Ljava/lang/System;->identityHashCode(Ljava/lang/Object;)I

    move-result p2

    .line 1570
    sget v0, Lcom/toolkitdev/security/RuntimeGuard;->sDialogShownActivityHash:I

    if-ne v0, p2, :cond_5

    .line 1571
    return-void

    .line 1573
    :cond_5
    sput p2, Lcom/toolkitdev/security/RuntimeGuard;->sDialogShownActivityHash:I

    .line 1576
    :try_start_1
    new-instance p2, Ljava/lang/StringBuilder;

    invoke-direct {p2}, Ljava/lang/StringBuilder;-><init>()V

    const-string v0, "Perangkat Anda terdeteksi memiliki pelanggaran keamanan:\n\n\u2022 "

    invoke-virtual {p2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p2

    invoke-virtual {p2, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    const-string p2, "\n\nDemi melindungi data dan transaksi Anda, seluruh akses & transaksi diblokir pada perangkat ini."

    invoke-virtual {p1, p2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    .line 1580
    new-instance p2, Landroid/app/AlertDialog$Builder;

    const v0, 0x10302d1

    invoke-direct {p2, p0, v0}, Landroid/app/AlertDialog$Builder;-><init>(Landroid/content/Context;I)V

    .line 1582
    const-string v0, "\u26a0\ufe0f Peringatan Keamanan Perangkat"

    invoke-virtual {p2, v0}, Landroid/app/AlertDialog$Builder;->setTitle(Ljava/lang/CharSequence;)Landroid/app/AlertDialog$Builder;

    .line 1583
    invoke-virtual {p2, p1}, Landroid/app/AlertDialog$Builder;->setMessage(Ljava/lang/CharSequence;)Landroid/app/AlertDialog$Builder;

    .line 1584
    const/4 p1, 0x0

    invoke-virtual {p2, p1}, Landroid/app/AlertDialog$Builder;->setCancelable(Z)Landroid/app/AlertDialog$Builder;

    .line 1585
    const-string v0, "Keluar Aplikasi"

    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$ExitListener;

    invoke-direct {v1, p0}, Lcom/toolkitdev/security/RuntimeGuard$ExitListener;-><init>(Landroid/app/Activity;)V

    invoke-virtual {p2, v0, v1}, Landroid/app/AlertDialog$Builder;->setPositiveButton(Ljava/lang/CharSequence;Landroid/content/DialogInterface$OnClickListener;)Landroid/app/AlertDialog$Builder;

    .line 1586
    invoke-virtual {p2}, Landroid/app/AlertDialog$Builder;->create()Landroid/app/AlertDialog;

    move-result-object p2

    .line 1587
    invoke-virtual {p2, p1}, Landroid/app/AlertDialog;->setCanceledOnTouchOutside(Z)V

    .line 1588
    new-instance p1, Lcom/toolkitdev/security/RuntimeGuard$9;

    invoke-direct {p1, p0}, Lcom/toolkitdev/security/RuntimeGuard$9;-><init>(Landroid/app/Activity;)V

    invoke-virtual {p2, p1}, Landroid/app/AlertDialog;->setOnCancelListener(Landroid/content/DialogInterface$OnCancelListener;)V

    .line 1594
    new-instance p1, Lcom/toolkitdev/security/RuntimeGuard$10;

    invoke-direct {p1, p0}, Lcom/toolkitdev/security/RuntimeGuard$10;-><init>(Landroid/app/Activity;)V

    invoke-virtual {p2, p1}, Landroid/app/AlertDialog;->setOnDismissListener(Landroid/content/DialogInterface$OnDismissListener;)V

    .line 1600
    new-instance p1, Lcom/toolkitdev/security/RuntimeGuard$11;

    invoke-direct {p1, p0}, Lcom/toolkitdev/security/RuntimeGuard$11;-><init>(Landroid/app/Activity;)V

    invoke-virtual {p2, p1}, Landroid/app/AlertDialog;->setOnKeyListener(Landroid/content/DialogInterface$OnKeyListener;)V

    .line 1610
    invoke-virtual {p2}, Landroid/app/AlertDialog;->show()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    .line 1611
    return-void

    .line 1612
    :catchall_1
    move-exception p1

    .line 1613
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->terminateActivityAndApp(Landroid/app/Activity;)V

    .line 1614
    return-void

    .line 1567
    :cond_6
    :goto_1
    return-void

    .line 1618
    :cond_7
    if-eqz p0, :cond_8

    .line 1620
    :try_start_2
    new-instance p2, Ljava/lang/StringBuilder;

    invoke-direct {p2}, Ljava/lang/StringBuilder;-><init>()V

    const-string v0, "Keamanan perangkat tidak memenuhi syarat: "

    invoke-virtual {p2, v0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p2

    invoke-virtual {p2, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-static {p0, p1, v1}, Landroid/widget/Toast;->makeText(Landroid/content/Context;Ljava/lang/CharSequence;I)Landroid/widget/Toast;

    move-result-object p0

    invoke-virtual {p0}, Landroid/widget/Toast;->show()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    goto :goto_2

    .line 1621
    :catchall_2
    move-exception p0

    :goto_2
    nop

    .line 1623
    :cond_8
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->terminateApp()V

    .line 1624
    return-void
.end method

.method private static hasPackage(Landroid/content/Context;Ljava/lang/String;)Z
    .locals 1

    .line 215
    const/4 v0, 0x0

    if-eqz p0, :cond_1

    if-nez p1, :cond_0

    goto :goto_0

    .line 217
    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getPackageManager()Landroid/content/pm/PackageManager;

    move-result-object p0

    invoke-virtual {p0, p1, v0}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 218
    const/4 p0, 0x1

    return p0

    .line 219
    :catchall_0
    move-exception p0

    .line 220
    return v0

    .line 215
    :cond_1
    :goto_0
    return v0
.end method

.method private static inspectAuthorizationListForRootOfTrust([BLcom/toolkitdev/security/RuntimeGuard$DerElement;Ljava/lang/String;)Ljava/lang/String;
    .locals 10

    .line 571
    const/4 v0, 0x0

    if-eqz p1, :cond_d

    iget-boolean v1, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->constructed:Z

    if-nez v1, :cond_0

    goto/16 :goto_5

    .line 572
    :cond_0
    iget v1, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    .line 573
    iget v2, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget p1, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v2, p1

    .line 574
    :goto_0
    if-ge v1, v2, :cond_c

    .line 575
    invoke-static {p0, v1, v2}, Lcom/toolkitdev/security/RuntimeGuard;->readDer([BII)Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    move-result-object p1

    .line 576
    if-nez p1, :cond_1

    goto/16 :goto_4

    .line 577
    :cond_1
    iget v1, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->nextPos:I

    .line 579
    iget v3, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->tagClass:I

    const/4 v4, 0x2

    if-ne v3, v4, :cond_b

    iget v3, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->tagNumber:I

    const/16 v5, 0x2c0

    if-ne v3, v5, :cond_b

    .line 580
    iget v3, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v5, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget p1, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v5, p1

    invoke-static {p0, v3, v5}, Lcom/toolkitdev/security/RuntimeGuard;->readDer([BII)Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    move-result-object p1

    .line 581
    if-eqz p1, :cond_a

    iget-boolean v3, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->constructed:Z

    if-nez v3, :cond_2

    goto/16 :goto_3

    .line 582
    :cond_2
    iget v3, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    .line 583
    iget v5, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget p1, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v5, p1

    .line 584
    new-instance p1, Ljava/util/ArrayList;

    invoke-direct {p1}, Ljava/util/ArrayList;-><init>()V

    .line 585
    :goto_1
    if-ge v3, v5, :cond_4

    invoke-interface {p1}, Ljava/util/List;->size()I

    move-result v6

    const/4 v7, 0x6

    if-ge v6, v7, :cond_4

    .line 586
    invoke-static {p0, v3, v5}, Lcom/toolkitdev/security/RuntimeGuard;->readDer([BII)Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    move-result-object v3

    .line 587
    if-nez v3, :cond_3

    goto :goto_2

    .line 588
    :cond_3
    invoke-interface {p1, v3}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 589
    iget v3, v3, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->nextPos:I

    .line 590
    goto :goto_1

    .line 591
    :cond_4
    :goto_2
    invoke-interface {p1}, Ljava/util/List;->size()I

    move-result v3

    const/4 v5, 0x3

    if-lt v3, v5, :cond_b

    .line 592
    const/4 v3, 0x0

    invoke-interface {p1, v3}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object v6

    check-cast v6, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    .line 593
    iget v7, v6, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v8, v6, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v6, v6, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v8, v6

    invoke-static {p0, v7, v8}, Ljava/util/Arrays;->copyOfRange([BII)[B

    move-result-object v6

    .line 594
    const/4 v7, 0x1

    invoke-interface {p1, v7}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object v8

    check-cast v8, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    .line 595
    iget v9, v8, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    if-lez v9, :cond_5

    iget v8, v8, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    aget-byte v8, p0, v8

    if-eqz v8, :cond_5

    const/4 v3, 0x1

    .line 596
    :cond_5
    invoke-interface {p1, v4}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object v4

    check-cast v4, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    invoke-static {p0, v4}, Lcom/toolkitdev/security/RuntimeGuard;->readDerInt([BLcom/toolkitdev/security/RuntimeGuard$DerElement;)I

    move-result v4

    .line 598
    if-nez v3, :cond_6

    .line 599
    const-string p0, "Bootloader Unlocked terdeteksi langsung dari Hardware TEE Keystore"

    return-object p0

    .line 601
    :cond_6
    if-eqz v4, :cond_7

    .line 602
    new-instance p0, Ljava/lang/StringBuilder;

    invoke-direct {p0}, Ljava/lang/StringBuilder;-><init>()V

    const-string p1, "Verified Boot tidak terverifikasi pada Hardware TEE (state="

    invoke-virtual {p0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p0

    invoke-virtual {p0, v4}, Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;

    move-result-object p0

    const-string p1, ")"

    invoke-virtual {p0, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    return-object p0

    .line 605
    :cond_7
    invoke-static {v6}, Lcom/toolkitdev/security/RuntimeGuard;->isAllZero([B)Z

    move-result v3

    if-eqz v3, :cond_8

    .line 606
    const-string p0, "Hardware Attestation dipalsukan (TrickyStore / verifiedBootKey kosong/nol)"

    return-object p0

    .line 609
    :cond_8
    invoke-interface {p1}, Ljava/util/List;->size()I

    move-result v3

    const/4 v4, 0x4

    if-lt v3, v4, :cond_b

    .line 610
    invoke-interface {p1, v5}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object p1

    check-cast p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    .line 611
    iget v3, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v4, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget p1, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v4, p1

    invoke-static {p0, v3, v4}, Ljava/util/Arrays;->copyOfRange([BII)[B

    move-result-object p1

    .line 612
    array-length v3, p1

    if-lez v3, :cond_9

    invoke-static {p1}, Lcom/toolkitdev/security/RuntimeGuard;->isAllZero([B)Z

    move-result v3

    if-eqz v3, :cond_9

    .line 613
    const-string p0, "Hardware Attestation dipalsukan (TrickyStore / verifiedBootHash nol)"

    return-object p0

    .line 615
    :cond_9
    array-length v3, p1

    const/16 v4, 0x20

    if-ne v3, v4, :cond_b

    if-eqz p2, :cond_b

    .line 616
    invoke-virtual {p2}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v3

    invoke-virtual {v3}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v3

    .line 617
    invoke-virtual {v3}, Ljava/lang/String;->length()I

    move-result v4

    const/16 v5, 0x40

    if-ne v4, v5, :cond_b

    const-string v4, "0000000000000000000000000000000000000000000000000000000000000000"

    invoke-virtual {v3, v4}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v4

    if-nez v4, :cond_b

    .line 618
    invoke-static {p1}, Lcom/toolkitdev/security/RuntimeGuard;->toHexLower([B)Ljava/lang/String;

    move-result-object p1

    .line 619
    invoke-virtual {v3, p1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result p1

    if-nez p1, :cond_b

    .line 620
    const-string p0, "Manipulasi Hardware Attestation terdeteksi (TrickyStore / vbmeta.digest tidak cocok dengan TEE)"

    return-object p0

    .line 581
    :cond_a
    :goto_3
    return-object v0

    .line 627
    :cond_b
    goto/16 :goto_0

    .line 628
    :cond_c
    :goto_4
    return-object v0

    .line 571
    :cond_d
    :goto_5
    return-object v0
.end method

.method public static install(Landroid/content/Context;)V
    .locals 7

    .line 1627
    if-nez p0, :cond_0

    return-void

    .line 1628
    :cond_0
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v0

    .line 1629
    sget-wide v2, Lcom/toolkitdev/security/RuntimeGuard;->sInstallStartElapsedMs:J

    const-wide/16 v4, 0x0

    cmp-long v6, v2, v4

    if-nez v6, :cond_1

    .line 1630
    sput-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sInstallStartElapsedMs:J

    .line 1633
    :cond_1
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationContext()Landroid/content/Context;

    move-result-object v2

    if-eqz v2, :cond_2

    invoke-virtual {p0}, Landroid/content/Context;->getApplicationContext()Landroid/content/Context;

    move-result-object v2

    goto :goto_0

    :cond_2
    move-object v2, p0

    :goto_0
    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sAppContext:Landroid/content/Context;

    .line 1634
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sAppContext:Landroid/content/Context;

    instance-of v2, v2, Landroid/app/Application;

    const/4 v3, 0x1

    if-eqz v2, :cond_3

    sget-boolean v2, Lcom/toolkitdev/security/RuntimeGuard;->sInstalled:Z

    if-nez v2, :cond_3

    .line 1635
    sput-boolean v3, Lcom/toolkitdev/security/RuntimeGuard;->sInstalled:Z

    .line 1636
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sAppContext:Landroid/content/Context;

    check-cast v2, Landroid/app/Application;

    new-instance v4, Lcom/toolkitdev/security/RuntimeGuard$GuardCallbacks;

    invoke-direct {v4}, Lcom/toolkitdev/security/RuntimeGuard$GuardCallbacks;-><init>()V

    invoke-virtual {v2, v4}, Landroid/app/Application;->registerActivityLifecycleCallbacks(Landroid/app/Application$ActivityLifecycleCallbacks;)V

    .line 1638
    :cond_3
    instance-of v2, p0, Landroid/app/Activity;

    if-eqz v2, :cond_4

    .line 1639
    new-instance v2, Ljava/lang/ref/WeakReference;

    move-object v4, p0

    check-cast v4, Landroid/app/Activity;

    invoke-direct {v2, v4}, Ljava/lang/ref/WeakReference;-><init>(Ljava/lang/Object;)V

    sput-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentActivityRef:Ljava/lang/ref/WeakReference;

    .line 1640
    check-cast p0, Landroid/app/Activity;

    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->captureColdStartOnFirstFrame(Landroid/app/Activity;)V

    .line 1643
    :cond_4
    sget-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sInitialScanScheduled:Ljava/util/concurrent/atomic/AtomicBoolean;

    const/4 v2, 0x0

    invoke-virtual {p0, v2, v3}, Ljava/util/concurrent/atomic/AtomicBoolean;->compareAndSet(ZZ)Z

    move-result p0

    if-eqz p0, :cond_5

    .line 1644
    new-instance p0, Landroid/os/Handler;

    invoke-static {}, Landroid/os/Looper;->getMainLooper()Landroid/os/Looper;

    move-result-object v2

    invoke-direct {p0, v2}, Landroid/os/Handler;-><init>(Landroid/os/Looper;)V

    new-instance v2, Lcom/toolkitdev/security/RuntimeGuard$12;

    invoke-direct {v2}, Lcom/toolkitdev/security/RuntimeGuard$12;-><init>()V

    const-wide/16 v3, 0xdac

    invoke-virtual {p0, v2, v3, v4}, Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z

    .line 1654
    :cond_5
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v2

    sub-long/2addr v2, v0

    sput-wide v2, Lcom/toolkitdev/security/RuntimeGuard;->sGuardInitMainThreadMs:J
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_1

    .line 1655
    :catchall_0
    move-exception p0

    :goto_1
    nop

    .line 1656
    return-void
.end method

.method private static isAllZero([B)Z
    .locals 5

    .line 259
    const/4 v0, 0x1

    if-eqz p0, :cond_3

    array-length v1, p0

    if-nez v1, :cond_0

    goto :goto_1

    .line 260
    :cond_0
    array-length v1, p0

    const/4 v2, 0x0

    const/4 v3, 0x0

    :goto_0
    if-ge v3, v1, :cond_2

    aget-byte v4, p0, v3

    .line 261
    if-eqz v4, :cond_1

    return v2

    .line 260
    :cond_1
    add-int/lit8 v3, v3, 0x1

    goto :goto_0

    .line 263
    :cond_2
    return v0

    .line 259
    :cond_3
    :goto_1
    return v0
.end method

.method private static isCurrentDeviceOrUserWhitelisted(Landroid/content/Context;)Z
    .locals 4

    .line 852
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    const/4 v1, 0x1

    if-eqz v0, :cond_1

    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    invoke-virtual {v0}, Ljava/lang/String;->length()I

    move-result v0

    if-lez v0, :cond_1

    .line 853
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    monitor-enter v0

    .line 854
    :try_start_0
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedUserIds:Ljava/util/Set;

    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    invoke-interface {v2, v3}, Ljava/util/Set;->contains(Ljava/lang/Object;)Z

    move-result v2

    if-eqz v2, :cond_0

    .line 855
    monitor-exit v0

    return v1

    .line 857
    :cond_0
    monitor-exit v0

    goto :goto_0

    :catchall_0
    move-exception p0

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    throw p0

    .line 859
    :cond_1
    :goto_0
    if-eqz p0, :cond_5

    .line 860
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->getDeviceHash(Landroid/content/Context;)Ljava/lang/String;

    move-result-object p0

    .line 861
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sRawAndroidId:Ljava/lang/String;

    .line 862
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    monitor-enter v2

    .line 863
    :try_start_1
    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v3

    if-lez v3, :cond_2

    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    invoke-interface {v3, p0}, Ljava/util/Set;->contains(Ljava/lang/Object;)Z

    move-result p0

    if-nez p0, :cond_3

    .line 864
    :cond_2
    invoke-virtual {v0}, Ljava/lang/String;->length()I

    move-result p0

    if-lez p0, :cond_4

    sget-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sWhitelistedDeviceHashes:Ljava/util/Set;

    invoke-interface {p0, v0}, Ljava/util/Set;->contains(Ljava/lang/Object;)Z

    move-result p0

    if-eqz p0, :cond_4

    .line 865
    :cond_3
    monitor-exit v2

    return v1

    .line 867
    :cond_4
    monitor-exit v2

    goto :goto_1

    :catchall_1
    move-exception p0

    monitor-exit v2
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    throw p0

    .line 869
    :cond_5
    :goto_1
    const/4 p0, 0x0

    return p0
.end method

.method public static isDeveloperOptionsEnabled(Landroid/content/Context;)Z
    .locals 2

    .line 895
    const/4 v0, 0x0

    if-nez p0, :cond_0

    return v0

    .line 897
    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getContentResolver()Landroid/content/ContentResolver;

    move-result-object p0

    .line 898
    const-string v1, "development_settings_enabled"

    invoke-static {p0, v1, v0}, Landroid/provider/Settings$Global;->getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I

    move-result p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 899
    const/4 v1, 0x1

    if-ne p0, v1, :cond_1

    return v1

    .line 900
    :catchall_0
    move-exception p0

    :cond_1
    nop

    .line 901
    return v0
.end method

.method public static isDeviceRooted()Z
    .locals 11

    .line 269
    const-string v9, "/data/adb/ksu"

    const-string v10, "/data/adb/apatch"

    const-string v0, "/system/bin/su"

    const-string v1, "/system/xbin/su"

    const-string v2, "/sbin/su"

    const-string v3, "/vendor/bin/su"

    const-string v4, "/data/local/xbin/su"

    const-string v5, "/system/app/Superuser.apk"

    const-string v6, "/sbin/.magisk"

    const-string v7, "/debug_ramdisk/.magisk"

    const-string v8, "/data/adb/magisk"

    filled-new-array/range {v0 .. v10}, [Ljava/lang/String;

    move-result-object v0

    .line 282
    const/4 v1, 0x0

    const/4 v2, 0x0

    :goto_0
    const/4 v3, 0x1

    const/16 v4, 0xb

    if-ge v2, v4, :cond_1

    aget-object v4, v0, v2

    .line 283
    invoke-static {v4}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v4

    if-eqz v4, :cond_0

    return v3

    .line 282
    :cond_0
    add-int/lit8 v2, v2, 0x1

    goto :goto_0

    .line 286
    :cond_1
    sget-object v0, Landroid/os/Build;->TAGS:Ljava/lang/String;

    if-eqz v0, :cond_2

    sget-object v0, Landroid/os/Build;->TAGS:Ljava/lang/String;

    const-string v2, "test-keys"

    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v0

    if-eqz v0, :cond_2

    .line 287
    return v3

    .line 290
    :cond_2
    nop

    .line 292
    const/4 v2, 0x0

    :try_start_0
    new-instance v4, Ljava/io/BufferedReader;

    new-instance v0, Ljava/io/FileReader;

    const-string v5, "/proc/self/mounts"

    invoke-direct {v0, v5}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v4, v0}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    .line 294
    :goto_1
    :try_start_1
    invoke-virtual {v4}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v0

    if-eqz v0, :cond_5

    .line 295
    invoke-virtual {v0}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v0

    .line 296
    const-string v2, "magisk"

    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "kernelsu"

    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "apatch"

    .line 297
    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "debug_ramdisk"

    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "core/mirror"

    .line 298
    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "/data/adb/modules"

    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "shamiko"

    .line 299
    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v2

    if-nez v2, :cond_4

    const-string v2, "susfs"

    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v0
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    if-eqz v0, :cond_3

    goto :goto_2

    .line 302
    :cond_3
    goto :goto_1

    .line 300
    :cond_4
    :goto_2
    nop

    .line 305
    nop

    .line 306
    :try_start_2
    invoke-virtual {v4}, Ljava/io/BufferedReader;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    goto :goto_3

    :catchall_0
    move-exception v0

    .line 300
    :goto_3
    return v3

    .line 305
    :cond_5
    nop

    .line 306
    :try_start_3
    invoke-virtual {v4}, Ljava/io/BufferedReader;->close()V

    goto :goto_5

    :catchall_1
    move-exception v0

    goto :goto_5

    .line 303
    :catchall_2
    move-exception v0

    move-object v2, v4

    goto :goto_4

    :catchall_3
    move-exception v0

    .line 305
    :goto_4
    if-eqz v2, :cond_6

    .line 306
    invoke-virtual {v2}, Ljava/io/BufferedReader;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    .line 309
    :cond_6
    :goto_5
    return v1
.end method

.method public static isEmulatorDetected()Z
    .locals 23

    .line 750
    const-string v10, "/system/lib64/libndk_translation.so"

    const-string v11, "/system/lib/libhoudini.so"

    const-string v0, "/dev/qemu_pipe"

    const-string v1, "/dev/socket/qemud"

    const-string v2, "/dev/goldfish_pipe"

    const-string v3, "/sys/qemu_trace"

    const-string v4, "/dev/socket/genyd"

    const-string v5, "/dev/vboxguest"

    const-string v6, "/dev/mumu_pipe"

    const-string v7, "/dev/waydroid_pipe"

    const-string v8, "/system/bin/nox-prop"

    const-string v9, "/system/bin/microvirt-prop"

    filled-new-array/range {v0 .. v11}, [Ljava/lang/String;

    move-result-object v0

    .line 764
    const/4 v1, 0x0

    const/4 v2, 0x0

    :goto_0
    const/4 v3, 0x1

    const/16 v4, 0xc

    if-ge v2, v4, :cond_1

    aget-object v4, v0, v2

    .line 765
    invoke-static {v4}, Lcom/toolkitdev/security/RuntimeGuard;->fileExists(Ljava/lang/String;)Z

    move-result v4

    if-eqz v4, :cond_0

    return v3

    .line 764
    :cond_0
    add-int/lit8 v2, v2, 0x1

    goto :goto_0

    .line 767
    :cond_1
    sget-object v4, Landroid/os/Build;->FINGERPRINT:Ljava/lang/String;

    sget-object v5, Landroid/os/Build;->HARDWARE:Ljava/lang/String;

    sget-object v6, Landroid/os/Build;->MODEL:Ljava/lang/String;

    sget-object v7, Landroid/os/Build;->MANUFACTURER:Ljava/lang/String;

    sget-object v8, Landroid/os/Build;->BRAND:Ljava/lang/String;

    sget-object v9, Landroid/os/Build;->DEVICE:Ljava/lang/String;

    sget-object v10, Landroid/os/Build;->PRODUCT:Ljava/lang/String;

    sget-object v11, Landroid/os/Build;->BOARD:Ljava/lang/String;

    filled-new-array/range {v4 .. v11}, [Ljava/lang/String;

    move-result-object v0

    .line 777
    const-string v21, "android sdk built for"

    const-string v22, "windows subsystem for android"

    const-string v4, "goldfish"

    const-string v5, "ranchu"

    const-string v6, "qemu"

    const-string v7, "sdk_gphone"

    const-string v8, "generic_x86"

    const-string v9, "vbox86"

    const-string v10, "nox"

    const-string v11, "genymotion"

    const-string v12, "bluestacks"

    const-string v13, "ldplayer"

    const-string v14, "memu"

    const-string v15, "mumu"

    const-string v16, "microvirt"

    const-string v17, "waydroid"

    const-string v18, "cuttlefish"

    const-string v19, "vsoc_"

    const-string v20, "emulator"

    filled-new-array/range {v4 .. v22}, [Ljava/lang/String;

    move-result-object v2

    .line 783
    const/4 v4, 0x0

    :goto_1
    const/16 v5, 0x8

    if-ge v4, v5, :cond_5

    aget-object v5, v0, v4

    .line 784
    if-nez v5, :cond_2

    goto :goto_3

    .line 785
    :cond_2
    invoke-virtual {v5}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v5

    .line 786
    const/4 v6, 0x0

    :goto_2
    const/16 v7, 0x13

    if-ge v6, v7, :cond_4

    aget-object v7, v2, v6

    .line 787
    invoke-virtual {v5, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-eqz v7, :cond_3

    return v3

    .line 786
    :cond_3
    add-int/lit8 v6, v6, 0x1

    goto :goto_2

    .line 783
    :cond_4
    :goto_3
    add-int/lit8 v4, v4, 0x1

    goto :goto_1

    .line 790
    :cond_5
    nop

    .line 792
    const/4 v2, 0x0

    :try_start_0
    new-instance v4, Ljava/io/BufferedReader;

    new-instance v0, Ljava/io/FileReader;

    const-string v5, "/proc/tty/drivers"

    invoke-direct {v0, v5}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v4, v0}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    .line 794
    :cond_6
    :try_start_1
    invoke-virtual {v4}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v0

    if-eqz v0, :cond_7

    .line 795
    invoke-virtual {v0}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v0

    const-string v2, "goldfish"

    invoke-virtual {v0, v2}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v0
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    if-eqz v0, :cond_6

    .line 799
    nop

    .line 800
    :try_start_2
    invoke-virtual {v4}, Ljava/io/BufferedReader;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    goto :goto_4

    :catchall_0
    move-exception v0

    .line 795
    :goto_4
    return v3

    .line 799
    :cond_7
    nop

    .line 800
    :try_start_3
    invoke-virtual {v4}, Ljava/io/BufferedReader;->close()V

    goto :goto_6

    :catchall_1
    move-exception v0

    goto :goto_6

    .line 797
    :catchall_2
    move-exception v0

    move-object v2, v4

    goto :goto_5

    :catchall_3
    move-exception v0

    .line 799
    :goto_5
    if-eqz v2, :cond_8

    .line 800
    invoke-virtual {v2}, Ljava/io/BufferedReader;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    .line 803
    :cond_8
    :goto_6
    return v1
.end method

.method public static isHookFrameworkDetected()Z
    .locals 9

    .line 676
    const-string v0, "substrate"

    const-string v1, "lsposed"

    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->isPureJavaMethodHooked()Z

    move-result v2

    const/4 v3, 0x1

    if-eqz v2, :cond_0

    return v3

    .line 679
    :cond_0
    const/4 v2, 0x0

    :try_start_0
    new-instance v4, Ljava/lang/Throwable;

    invoke-direct {v4}, Ljava/lang/Throwable;-><init>()V

    invoke-virtual {v4}, Ljava/lang/Throwable;->getStackTrace()[Ljava/lang/StackTraceElement;

    move-result-object v4

    .line 680
    if-eqz v4, :cond_3

    .line 681
    array-length v5, v4

    const/4 v6, 0x0

    :goto_0
    if-ge v6, v5, :cond_3

    aget-object v7, v4, v6

    .line 682
    invoke-virtual {v7}, Ljava/lang/StackTraceElement;->getClassName()Ljava/lang/String;

    move-result-object v7

    .line 683
    if-eqz v7, :cond_2

    .line 684
    invoke-virtual {v7}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v7

    .line 685
    const-string v8, "xposed"

    invoke-virtual {v7, v8}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v8

    if-nez v8, :cond_1

    invoke-virtual {v7, v1}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v8

    if-nez v8, :cond_1

    const-string v8, "lsphooker"

    .line 686
    invoke-virtual {v7, v8}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v8

    if-nez v8, :cond_1

    const-string v8, "edhooker"

    invoke-virtual {v7, v8}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v8

    if-nez v8, :cond_1

    .line 687
    invoke-virtual {v7, v0}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v8

    if-nez v8, :cond_1

    const-string v8, "frida"

    invoke-virtual {v7, v8}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    if-eqz v7, :cond_2

    .line 688
    :cond_1
    return v3

    .line 681
    :cond_2
    add-int/lit8 v6, v6, 0x1

    goto :goto_0

    .line 693
    :catchall_0
    move-exception v4

    :cond_3
    nop

    .line 695
    nop

    .line 697
    const/4 v4, 0x0

    :try_start_1
    new-instance v5, Ljava/io/BufferedReader;

    new-instance v6, Ljava/io/FileReader;

    const-string v7, "/proc/self/maps"

    invoke-direct {v6, v7}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v5, v6}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_4

    .line 699
    :goto_1
    :try_start_2
    invoke-virtual {v5}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v6

    if-eqz v6, :cond_6

    .line 700
    invoke-virtual {v6}, Ljava/lang/String;->toLowerCase()Ljava/lang/String;

    move-result-object v6

    .line 701
    const-string v7, "frida-agent"

    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "frida-server"

    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "gumjs"

    .line 702
    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "libfrida"

    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "libzygisk"

    .line 703
    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    invoke-virtual {v6, v1}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "lsplant"

    .line 704
    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "edxposed"

    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "riru"

    .line 705
    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    invoke-virtual {v6, v0}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "libgadget"

    .line 706
    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "shamiko"

    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "devoptshide"

    .line 707
    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v7

    if-nez v7, :cond_5

    const-string v7, "hidemyapplist"

    invoke-virtual {v6, v7}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v6
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_3

    if-eqz v6, :cond_4

    goto :goto_2

    .line 710
    :cond_4
    goto :goto_1

    .line 708
    :cond_5
    :goto_2
    nop

    .line 713
    nop

    .line 714
    :try_start_3
    invoke-virtual {v5}, Ljava/io/BufferedReader;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    goto :goto_3

    :catchall_1
    move-exception v0

    .line 708
    :goto_3
    return v3

    .line 713
    :cond_6
    nop

    .line 714
    :goto_4
    :try_start_4
    invoke-virtual {v5}, Ljava/io/BufferedReader;->close()V
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_2

    goto :goto_6

    :catchall_2
    move-exception v0

    goto :goto_6

    .line 711
    :catchall_3
    move-exception v0

    goto :goto_5

    :catchall_4
    move-exception v0

    move-object v5, v4

    .line 713
    :goto_5
    if-eqz v5, :cond_7

    .line 714
    goto :goto_4

    .line 718
    :cond_7
    :goto_6
    nop

    .line 720
    :try_start_5
    new-instance v0, Ljava/io/BufferedReader;

    new-instance v1, Ljava/io/FileReader;

    const-string v5, "/proc/net/tcp"

    invoke-direct {v1, v5}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v0, v1}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_8

    .line 722
    :cond_8
    :try_start_6
    invoke-virtual {v0}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v1

    if-eqz v1, :cond_a

    .line 723
    const-string v4, ":69A2"

    invoke-virtual {v1, v4}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v4

    if-nez v4, :cond_9

    const-string v4, "27042"

    invoke-virtual {v1, v4}, Ljava/lang/String;->contains(Ljava/lang/CharSequence;)Z

    move-result v1
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_7

    if-eqz v1, :cond_8

    .line 724
    :cond_9
    nop

    .line 729
    nop

    .line 730
    :try_start_7
    invoke-virtual {v0}, Ljava/io/BufferedReader;->close()V
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_5

    goto :goto_7

    :catchall_5
    move-exception v0

    .line 724
    :goto_7
    return v3

    .line 729
    :cond_a
    nop

    .line 730
    :try_start_8
    invoke-virtual {v0}, Ljava/io/BufferedReader;->close()V

    goto :goto_9

    :catchall_6
    move-exception v0

    goto :goto_9

    .line 727
    :catchall_7
    move-exception v1

    move-object v4, v0

    goto :goto_8

    :catchall_8
    move-exception v0

    .line 729
    :goto_8
    if-eqz v4, :cond_b

    .line 730
    invoke-virtual {v4}, Ljava/io/BufferedReader;->close()V
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_6

    .line 734
    :cond_b
    :goto_9
    const-string v0, "org.lsposed.lspd.core.Main"

    const-string v1, "com.saurik.substrate.MS$2"

    const-string v4, "de.robv.android.xposed.XposedBridge"

    const-string v5, "de.robv.android.xposed.XC_MethodHook"

    filled-new-array {v4, v5, v0, v1}, [Ljava/lang/String;

    move-result-object v0

    .line 740
    const/4 v1, 0x0

    :goto_a
    const/4 v4, 0x4

    if-ge v1, v4, :cond_c

    aget-object v4, v0, v1

    .line 742
    :try_start_9
    invoke-static {v4}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_9

    .line 743
    return v3

    .line 744
    :catchall_9
    move-exception v4

    .line 740
    add-int/lit8 v1, v1, 0x1

    goto :goto_a

    .line 746
    :cond_c
    return v2
.end method

.method public static isMagiskOrRootAppInstalled(Landroid/content/Context;)Z
    .locals 29

    .line 313
    const-string v27, "com.dimonvideo.luckypatcher"

    const-string v28, "net.jolivier.cert.Importer"

    const-string v1, "com.topjohnwu.magisk"

    const-string v2, "io.github.vvb2060.magisk"

    const-string v3, "io.github.huskydg.magisk"

    const-string v4, "com.topjohnwu.magisk.alpha"

    const-string v5, "me.weishu.kernelsu"

    const-string v6, "com.rifsxd.ksunext"

    const-string v7, "com.sukisu.ultra"

    const-string v8, "io.github.a13e300.ksuwebui"

    const-string v9, "me.bmax.apatch"

    const-string v10, "org.lsposed.manager"

    const-string v11, "io.github.lsposed.manager"

    const-string v12, "org.meowcat.edxposed.manager"

    const-string v13, "de.robv.android.xposed.installer"

    const-string v14, "com.solohsu.android.edxp.manager"

    const-string v15, "net.accelf.devoptshide"

    const-string v16, "com.accelforce.devoptshide"

    const-string v17, "com.tsng.hidemyapplist"

    const-string v18, "com.google.android.hmal"

    const-string v19, "icu.nullptr.hidemyapplist"

    const-string v20, "io.github.chankyin.bootloaderspoofer"

    const-string v21, "eu.chainfire.supersu"

    const-string v22, "com.koushikdutta.superuser"

    const-string v23, "com.noshufou.android.su"

    const-string v24, "com.thirdparty.superuser"

    const-string v25, "ru.aaaaaccg.installer"

    const-string v26, "com.chelpus.lackypatch"

    filled-new-array/range {v1 .. v28}, [Ljava/lang/String;

    move-result-object v0

    .line 343
    const/4 v1, 0x0

    const/4 v2, 0x0

    :goto_0
    const/4 v3, 0x1

    const/16 v4, 0x1c

    if-ge v2, v4, :cond_1

    aget-object v4, v0, v2

    .line 344
    move-object/from16 v5, p0

    invoke-static {v5, v4}, Lcom/toolkitdev/security/RuntimeGuard;->hasPackage(Landroid/content/Context;Ljava/lang/String;)Z

    move-result v4

    if-eqz v4, :cond_0

    return v3

    .line 343
    :cond_0
    add-int/lit8 v2, v2, 0x1

    goto :goto_0

    .line 347
    :cond_1
    const-string v0, "ro.boot.verifiedbootstate"

    invoke-static {v0}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    .line 348
    const-string v2, "orange"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z

    move-result v2

    if-nez v2, :cond_7

    const-string v2, "yellow"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z

    move-result v2

    if-nez v2, :cond_7

    const-string v2, "red"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z

    move-result v0

    if-eqz v0, :cond_2

    goto :goto_2

    .line 351
    :cond_2
    const-string v0, "ro.boot.flash.locked"

    invoke-static {v0}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    const-string v2, "0"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :cond_3

    return v3

    .line 352
    :cond_3
    const-string v0, "ro.boot.vbmeta.device_state"

    invoke-static {v0}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    const-string v2, "unlocked"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equalsIgnoreCase(Ljava/lang/String;)Z

    move-result v0

    if-eqz v0, :cond_4

    return v3

    .line 353
    :cond_4
    const-string v0, "ro.boot.warranty_bit"

    invoke-static {v0}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    const-string v2, "1"

    invoke-virtual {v2, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-nez v0, :cond_6

    const-string v0, "ro.warranty_bit"

    invoke-static {v0}, Lcom/toolkitdev/security/RuntimeGuard;->getProp(Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    invoke-virtual {v2, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :cond_5

    goto :goto_1

    .line 355
    :cond_5
    return v1

    .line 353
    :cond_6
    :goto_1
    return v3

    .line 349
    :cond_7
    :goto_2
    return v3
.end method

.method private static isPureJavaMethodHooked()Z
    .locals 9

    .line 635
    const-string v0, "getString"

    const-string v1, "getInt"

    const/4 v2, 0x3

    const/4 v3, 0x2

    const/4 v4, 0x0

    const/4 v5, 0x1

    :try_start_0
    const-class v6, Landroid/provider/Settings$Global;

    new-array v7, v2, [Ljava/lang/Class;

    const-class v8, Landroid/content/ContentResolver;

    aput-object v8, v7, v4

    const-class v8, Ljava/lang/String;

    aput-object v8, v7, v5

    sget-object v8, Ljava/lang/Integer;->TYPE:Ljava/lang/Class;

    aput-object v8, v7, v3

    invoke-virtual {v6, v1, v7}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v6

    .line 637
    invoke-virtual {v6}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v6

    invoke-static {v6}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v6
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    if-eqz v6, :cond_0

    return v5

    .line 638
    :catchall_0
    move-exception v6

    :cond_0
    nop

    .line 640
    :try_start_1
    const-class v6, Landroid/provider/Settings$Global;

    new-array v7, v3, [Ljava/lang/Class;

    const-class v8, Landroid/content/ContentResolver;

    aput-object v8, v7, v4

    const-class v8, Ljava/lang/String;

    aput-object v8, v7, v5

    invoke-virtual {v6, v1, v7}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v6

    .line 642
    invoke-virtual {v6}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v6

    invoke-static {v6}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v6
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    if-eqz v6, :cond_1

    return v5

    .line 643
    :catchall_1
    move-exception v6

    :cond_1
    nop

    .line 645
    :try_start_2
    const-class v6, Landroid/provider/Settings$Global;

    new-array v7, v3, [Ljava/lang/Class;

    const-class v8, Landroid/content/ContentResolver;

    aput-object v8, v7, v4

    const-class v8, Ljava/lang/String;

    aput-object v8, v7, v5

    invoke-virtual {v6, v0, v7}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v6

    .line 647
    invoke-virtual {v6}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v6

    invoke-static {v6}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v6
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    if-eqz v6, :cond_2

    return v5

    .line 648
    :catchall_2
    move-exception v6

    :cond_2
    nop

    .line 650
    :try_start_3
    const-class v6, Landroid/provider/Settings$Secure;

    new-array v2, v2, [Ljava/lang/Class;

    const-class v7, Landroid/content/ContentResolver;

    aput-object v7, v2, v4

    const-class v7, Ljava/lang/String;

    aput-object v7, v2, v5

    sget-object v7, Ljava/lang/Integer;->TYPE:Ljava/lang/Class;

    aput-object v7, v2, v3

    invoke-virtual {v6, v1, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v1

    .line 652
    invoke-virtual {v1}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v1

    invoke-static {v1}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v1
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_3

    if-eqz v1, :cond_3

    return v5

    .line 653
    :catchall_3
    move-exception v1

    :cond_3
    nop

    .line 655
    :try_start_4
    const-class v1, Landroid/provider/Settings$Secure;

    new-array v2, v3, [Ljava/lang/Class;

    const-class v6, Landroid/content/ContentResolver;

    aput-object v6, v2, v4

    const-class v6, Ljava/lang/String;

    aput-object v6, v2, v5

    invoke-virtual {v1, v0, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    .line 657
    invoke-virtual {v0}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v0

    invoke-static {v0}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v0
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_4

    if-eqz v0, :cond_4

    return v5

    .line 658
    :catchall_4
    move-exception v0

    :cond_4
    nop

    .line 660
    :try_start_5
    const-class v0, Ljava/io/File;

    const-string v1, "exists"

    new-array v2, v4, [Ljava/lang/Class;

    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    .line 661
    invoke-virtual {v0}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v0

    invoke-static {v0}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v0
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_5

    if-eqz v0, :cond_5

    return v5

    .line 662
    :catchall_5
    move-exception v0

    :cond_5
    nop

    .line 664
    :try_start_6
    const-class v0, Ljava/lang/Runtime;

    const-string v1, "exec"

    new-array v2, v5, [Ljava/lang/Class;

    const-class v6, Ljava/lang/String;

    aput-object v6, v2, v4

    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    .line 665
    invoke-virtual {v0}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v0

    invoke-static {v0}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v0
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_6

    if-eqz v0, :cond_6

    return v5

    .line 666
    :catchall_6
    move-exception v0

    :cond_6
    nop

    .line 668
    :try_start_7
    const-string v0, "android.app.ApplicationPackageManager"

    invoke-static {v0}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v0

    .line 669
    const-string v1, "getPackageInfo"

    new-array v2, v3, [Ljava/lang/Class;

    const-class v3, Ljava/lang/String;

    aput-object v3, v2, v4

    sget-object v3, Ljava/lang/Integer;->TYPE:Ljava/lang/Class;

    aput-object v3, v2, v5

    invoke-virtual {v0, v1, v2}, Ljava/lang/Class;->getDeclaredMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v0

    .line 670
    invoke-virtual {v0}, Ljava/lang/reflect/Method;->getModifiers()I

    move-result v0

    invoke-static {v0}, Ljava/lang/reflect/Modifier;->isNative(I)Z

    move-result v0
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_7

    if-eqz v0, :cond_7

    return v5

    .line 671
    :catchall_7
    move-exception v0

    :cond_7
    nop

    .line 672
    return v4
.end method

.method public static isTracerOrDebuggerAttached()Z
    .locals 5

    .line 807
    invoke-static {}, Landroid/os/Debug;->isDebuggerConnected()Z

    move-result v0

    const/4 v1, 0x1

    if-nez v0, :cond_4

    invoke-static {}, Landroid/os/Debug;->waitingForDebugger()Z

    move-result v0

    if-eqz v0, :cond_0

    goto :goto_3

    .line 808
    :cond_0
    nop

    .line 810
    const/4 v0, 0x0

    :try_start_0
    new-instance v2, Ljava/io/BufferedReader;

    new-instance v3, Ljava/io/FileReader;

    const-string v4, "/proc/self/status"

    invoke-direct {v3, v4}, Ljava/io/FileReader;-><init>(Ljava/lang/String;)V

    invoke-direct {v2, v3}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    .line 812
    :cond_1
    :try_start_1
    invoke-virtual {v2}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v0

    if-eqz v0, :cond_2

    .line 813
    const-string v3, "TracerPid:"

    invoke-virtual {v0, v3}, Ljava/lang/String;->startsWith(Ljava/lang/String;)Z

    move-result v3

    if-eqz v3, :cond_1

    .line 814
    const/16 v3, 0xa

    invoke-virtual {v0, v3}, Ljava/lang/String;->substring(I)Ljava/lang/String;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object v0

    .line 815
    const-string v3, "0"

    invoke-virtual {v3, v0}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    if-nez v0, :cond_2

    .line 821
    nop

    .line 822
    :try_start_2
    invoke-virtual {v2}, Ljava/io/BufferedReader;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    goto :goto_0

    :catchall_0
    move-exception v0

    .line 815
    :goto_0
    return v1

    .line 821
    :cond_2
    nop

    .line 822
    :try_start_3
    invoke-virtual {v2}, Ljava/io/BufferedReader;->close()V

    goto :goto_2

    :catchall_1
    move-exception v0

    goto :goto_2

    .line 819
    :catchall_2
    move-exception v0

    move-object v0, v2

    goto :goto_1

    :catchall_3
    move-exception v1

    .line 821
    :goto_1
    if-eqz v0, :cond_3

    .line 822
    invoke-virtual {v0}, Ljava/io/BufferedReader;->close()V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    .line 825
    :cond_3
    :goto_2
    const/4 v0, 0x0

    return v0

    .line 807
    :cond_4
    :goto_3
    return v1
.end method

.method public static isUsbDebuggingEnabled(Landroid/content/Context;)Z
    .locals 4

    .line 881
    const/4 v0, 0x0

    if-nez p0, :cond_0

    return v0

    .line 883
    :cond_0
    :try_start_0
    invoke-virtual {p0}, Landroid/content/Context;->getContentResolver()Landroid/content/ContentResolver;

    move-result-object p0

    .line 884
    const-string v1, "adb_enabled"

    invoke-static {p0, v1, v0}, Landroid/provider/Settings$Global;->getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I

    move-result v1

    .line 885
    const/4 v2, 0x1

    if-ne v1, v2, :cond_1

    return v2

    .line 886
    :cond_1
    sget v1, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v3, 0x1e

    if-lt v1, v3, :cond_2

    .line 887
    const-string v1, "adb_wifi_enabled"

    invoke-static {p0, v1, v0}, Landroid/provider/Settings$Global;->getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I

    move-result p0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 888
    if-ne p0, v2, :cond_2

    return v2

    .line 890
    :catchall_0
    move-exception p0

    :cond_2
    nop

    .line 891
    return v0
.end method

.method private static declared-synchronized loadEmbeddedConfigOnce(Landroid/content/Context;)V
    .locals 5

    const-class v0, Lcom/toolkitdev/security/RuntimeGuard;

    monitor-enter v0

    .line 905
    :try_start_0
    sget-boolean v1, Lcom/toolkitdev/security/RuntimeGuard;->sConfigLoaded:Z

    if-nez v1, :cond_4

    if-nez p0, :cond_0

    goto :goto_4

    .line 906
    :cond_0
    const/4 v1, 0x1

    sput-boolean v1, Lcom/toolkitdev/security/RuntimeGuard;->sConfigLoaded:Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    .line 907
    nop

    .line 909
    const/4 v1, 0x0

    :try_start_1
    invoke-virtual {p0}, Landroid/content/Context;->getAssets()Landroid/content/res/AssetManager;

    move-result-object v2

    const-string v3, "tkd_guard_config.json"

    invoke-virtual {v2, v3}, Landroid/content/res/AssetManager;->open(Ljava/lang/String;)Ljava/io/InputStream;

    move-result-object v1

    .line 910
    new-instance v2, Ljava/io/BufferedReader;

    new-instance v3, Ljava/io/InputStreamReader;

    const-string v4, "UTF-8"

    invoke-direct {v3, v1, v4}, Ljava/io/InputStreamReader;-><init>(Ljava/io/InputStream;Ljava/lang/String;)V

    invoke-direct {v2, v3}, Ljava/io/BufferedReader;-><init>(Ljava/io/Reader;)V

    .line 911
    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V

    .line 913
    :goto_0
    invoke-virtual {v2}, Ljava/io/BufferedReader;->readLine()Ljava/lang/String;

    move-result-object v4

    if-eqz v4, :cond_1

    .line 914
    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    goto :goto_0

    .line 916
    :cond_1
    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v2

    invoke-static {v2}, Lcom/toolkitdev/security/RuntimeGuard;->applyPolicyJson(Ljava/lang/String;)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    .line 920
    if-eqz v1, :cond_2

    .line 921
    :goto_1
    :try_start_2
    invoke-virtual {v1}, Ljava/io/InputStream;->close()V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    goto :goto_2

    :catchall_0
    move-exception v1

    goto :goto_2

    .line 917
    :catchall_1
    move-exception v2

    .line 920
    if-eqz v1, :cond_2

    .line 921
    goto :goto_1

    .line 927
    :cond_2
    :goto_2
    :try_start_3
    const-string v1, "tkd_guard_v3_prefs"

    const/4 v2, 0x0

    invoke-virtual {p0, v1, v2}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;

    move-result-object p0

    .line 928
    const-string v1, "remote_policy_json"

    const-string v2, ""

    invoke-interface {p0, v1, v2}, Landroid/content/SharedPreferences;->getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p0

    .line 929
    if-eqz p0, :cond_3

    invoke-virtual {p0}, Ljava/lang/String;->length()I

    move-result v1

    const/4 v2, 0x2

    if-le v1, v2, :cond_3

    .line 930
    invoke-static {p0}, Lcom/toolkitdev/security/RuntimeGuard;->applyPolicyJson(Ljava/lang/String;)V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_2

    goto :goto_3

    .line 932
    :catchall_2
    move-exception p0

    :cond_3
    :goto_3
    nop

    .line 933
    monitor-exit v0

    return-void

    .line 905
    :cond_4
    :goto_4
    monitor-exit v0

    return-void

    .line 904
    :catchall_3
    move-exception p0

    :try_start_4
    monitor-exit v0
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_3

    throw p0
.end method

.method private static lockActivitySurface(Landroid/app/Activity;Ljava/lang/String;)V
    .locals 8

    .line 1414
    :try_start_0
    new-instance v0, Landroid/widget/FrameLayout;

    invoke-direct {v0, p0}, Landroid/widget/FrameLayout;-><init>(Landroid/content/Context;)V

    .line 1415
    const-string v1, "#0B1120"

    invoke-static {v1}, Landroid/graphics/Color;->parseColor(Ljava/lang/String;)I

    move-result v1

    invoke-virtual {v0, v1}, Landroid/widget/FrameLayout;->setBackgroundColor(I)V

    .line 1416
    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Landroid/widget/FrameLayout;->setClickable(Z)V

    .line 1417
    invoke-virtual {v0, v1}, Landroid/widget/FrameLayout;->setFocusable(Z)V

    .line 1418
    new-instance v2, Landroid/view/ViewGroup$LayoutParams;

    const/4 v3, -0x1

    invoke-direct {v2, v3, v3}, Landroid/view/ViewGroup$LayoutParams;-><init>(II)V

    invoke-virtual {v0, v2}, Landroid/widget/FrameLayout;->setLayoutParams(Landroid/view/ViewGroup$LayoutParams;)V

    .line 1422
    new-instance v2, Landroid/widget/LinearLayout;

    invoke-direct {v2, p0}, Landroid/widget/LinearLayout;-><init>(Landroid/content/Context;)V

    .line 1423
    invoke-virtual {v2, v1}, Landroid/widget/LinearLayout;->setOrientation(I)V

    .line 1424
    const/16 v1, 0x11

    invoke-virtual {v2, v1}, Landroid/widget/LinearLayout;->setGravity(I)V

    .line 1425
    const/16 v4, 0x40

    invoke-virtual {v2, v4, v4, v4, v4}, Landroid/widget/LinearLayout;->setPadding(IIII)V

    .line 1427
    new-instance v4, Landroid/widget/TextView;

    invoke-direct {v4, p0}, Landroid/widget/TextView;-><init>(Landroid/content/Context;)V

    .line 1428
    const-string v5, "\u26a0\ufe0f AKSES & TRANSAKSI DIBLOKIR"

    invoke-virtual {v4, v5}, Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V

    .line 1429
    const-string v5, "#EF4444"

    invoke-static {v5}, Landroid/graphics/Color;->parseColor(Ljava/lang/String;)I

    move-result v5

    invoke-virtual {v4, v5}, Landroid/widget/TextView;->setTextColor(I)V

    .line 1430
    const/high16 v5, 0x41900000    # 18.0f

    invoke-virtual {v4, v5}, Landroid/widget/TextView;->setTextSize(F)V

    .line 1431
    invoke-virtual {v4, v1}, Landroid/widget/TextView;->setGravity(I)V

    .line 1433
    new-instance v5, Landroid/widget/TextView;

    invoke-direct {v5, p0}, Landroid/widget/TextView;-><init>(Landroid/content/Context;)V

    .line 1434
    new-instance v6, Ljava/lang/StringBuilder;

    invoke-direct {v6}, Ljava/lang/StringBuilder;-><init>()V

    const-string v7, "\nPerangkat terdeteksi tidak aman:\n\n\u2022 "

    invoke-virtual {v6, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v6

    invoke-virtual {v6, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    const-string v6, "\n\nDemi keamanan akun & transaksi, aplikasi ditutup otomatis."

    invoke-virtual {p1, v6}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p1

    invoke-virtual {p1}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p1

    invoke-virtual {v5, p1}, Landroid/widget/TextView;->setText(Ljava/lang/CharSequence;)V

    .line 1436
    const-string p1, "#E2E8F0"

    invoke-static {p1}, Landroid/graphics/Color;->parseColor(Ljava/lang/String;)I

    move-result p1

    invoke-virtual {v5, p1}, Landroid/widget/TextView;->setTextColor(I)V

    .line 1437
    const/high16 p1, 0x41600000    # 14.0f

    invoke-virtual {v5, p1}, Landroid/widget/TextView;->setTextSize(F)V

    .line 1438
    invoke-virtual {v5, v1}, Landroid/widget/TextView;->setGravity(I)V

    .line 1440
    invoke-virtual {v2, v4}, Landroid/widget/LinearLayout;->addView(Landroid/view/View;)V

    .line 1441
    invoke-virtual {v2, v5}, Landroid/widget/LinearLayout;->addView(Landroid/view/View;)V

    .line 1442
    new-instance p1, Landroid/widget/FrameLayout$LayoutParams;

    invoke-direct {p1, v3, v3}, Landroid/widget/FrameLayout$LayoutParams;-><init>(II)V

    invoke-virtual {v0, v2, p1}, Landroid/widget/FrameLayout;->addView(Landroid/view/View;Landroid/view/ViewGroup$LayoutParams;)V

    .line 1446
    invoke-virtual {p0, v0}, Landroid/app/Activity;->setContentView(Landroid/view/View;)V

    .line 1447
    const/4 p1, 0x0

    invoke-virtual {p0, p1}, Landroid/app/Activity;->setFinishOnTouchOutside(Z)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    .line 1448
    :catchall_0
    move-exception p0

    :goto_0
    nop

    .line 1449
    return-void
.end method

.method private static native nativeFastCheck()I
.end method

.method private static native nativeGetProp(Ljava/lang/String;)Ljava/lang/String;
.end method

.method private static native nativeHardTerminate()V
.end method

.method private static native nativeReadPerfSnapshot()Ljava/lang/String;
.end method

.method private static native nativeScan()I
.end method

.method private static native nativeScanDetails()Ljava/lang/String;
.end method

.method private static native nativeScanWithPolicy(I)I
.end method

.method static parseKeyAttestationExtension([B[BLjava/lang/String;I)Ljava/lang/String;
    .locals 7

    .line 527
    const/4 v0, 0x0

    array-length v1, p0

    invoke-static {p0, v0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->readDer([BII)Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    move-result-object v0

    .line 528
    const/4 v1, 0x0

    if-eqz v0, :cond_b

    iget v2, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->tagNumber:I

    const/4 v3, 0x4

    if-eq v2, v3, :cond_0

    goto/16 :goto_3

    .line 530
    :cond_0
    iget v2, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v4, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v0, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v4, v0

    invoke-static {p0, v2, v4}, Lcom/toolkitdev/security/RuntimeGuard;->readDer([BII)Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    move-result-object v0

    .line 531
    if-eqz v0, :cond_a

    iget-boolean v2, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->constructed:Z

    if-eqz v2, :cond_a

    iget v2, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->tagNumber:I

    const/16 v4, 0x10

    if-eq v2, v4, :cond_1

    goto/16 :goto_2

    .line 533
    :cond_1
    iget v2, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    .line 534
    iget v4, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v0, v0, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v4, v0

    .line 535
    new-instance v0, Ljava/util/ArrayList;

    invoke-direct {v0}, Ljava/util/ArrayList;-><init>()V

    .line 536
    :goto_0
    if-ge v2, v4, :cond_3

    invoke-interface {v0}, Ljava/util/List;->size()I

    move-result v5

    const/16 v6, 0xa

    if-ge v5, v6, :cond_3

    .line 537
    invoke-static {p0, v2, v4}, Lcom/toolkitdev/security/RuntimeGuard;->readDer([BII)Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    move-result-object v2

    .line 538
    if-nez v2, :cond_2

    goto :goto_1

    .line 539
    :cond_2
    invoke-interface {v0, v2}, Ljava/util/List;->add(Ljava/lang/Object;)Z

    .line 540
    iget v2, v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->nextPos:I

    .line 541
    goto :goto_0

    .line 542
    :cond_3
    :goto_1
    invoke-interface {v0}, Ljava/util/List;->size()I

    move-result v2

    const/16 v4, 0x8

    if-ge v2, v4, :cond_4

    return-object v1

    .line 545
    :cond_4
    const/4 v2, 0x1

    invoke-interface {v0, v2}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object v2

    check-cast v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    invoke-static {p0, v2}, Lcom/toolkitdev/security/RuntimeGuard;->readDerInt([BLcom/toolkitdev/security/RuntimeGuard$DerElement;)I

    move-result v2

    .line 546
    if-nez v2, :cond_5

    const/16 v2, 0x1d

    if-lt p3, v2, :cond_5

    .line 547
    const-string p0, "Software-Only Key Attestation terdeteksi (TEE dibypass / Fake Keybox)"

    return-object p0

    .line 551
    :cond_5
    invoke-interface {v0, v3}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object p3

    check-cast p3, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    .line 552
    iget v2, p3, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    array-length v3, p1

    if-eq v2, v3, :cond_6

    .line 553
    const-string p0, "Challenge Hardware Attestation tidak cocok (Spoofing terdeteksi)"

    return-object p0

    .line 555
    :cond_6
    iget v2, p3, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget v3, p3, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    iget p3, p3, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    add-int/2addr v3, p3

    invoke-static {p0, v2, v3}, Ljava/util/Arrays;->copyOfRange([BII)[B

    move-result-object p3

    .line 556
    invoke-static {p3, p1}, Ljava/util/Arrays;->equals([B[B)Z

    move-result p1

    if-nez p1, :cond_7

    .line 557
    const-string p0, "Challenge Hardware Attestation dimanipulasi (Spoofing terdeteksi)"

    return-object p0

    .line 561
    :cond_7
    const/4 p1, 0x7

    invoke-interface {v0, p1}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object p1

    check-cast p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    invoke-static {p0, p1, p2}, Lcom/toolkitdev/security/RuntimeGuard;->inspectAuthorizationListForRootOfTrust([BLcom/toolkitdev/security/RuntimeGuard$DerElement;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p1

    .line 562
    if-eqz p1, :cond_8

    return-object p1

    .line 564
    :cond_8
    const/4 p1, 0x6

    invoke-interface {v0, p1}, Ljava/util/List;->get(I)Ljava/lang/Object;

    move-result-object p1

    check-cast p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    invoke-static {p0, p1, p2}, Lcom/toolkitdev/security/RuntimeGuard;->inspectAuthorizationListForRootOfTrust([BLcom/toolkitdev/security/RuntimeGuard$DerElement;Ljava/lang/String;)Ljava/lang/String;

    move-result-object p0

    .line 565
    if-eqz p0, :cond_9

    return-object p0

    .line 567
    :cond_9
    return-object v1

    .line 531
    :cond_a
    :goto_2
    return-object v1

    .line 528
    :cond_b
    :goto_3
    return-object v1
.end method

.method private static readDer([BII)Lcom/toolkitdev/security/RuntimeGuard$DerElement;
    .locals 7

    .line 481
    const/4 v0, 0x0

    if-lt p1, p2, :cond_0

    return-object v0

    .line 482
    :cond_0
    add-int/lit8 v1, p1, 0x1

    aget-byte p1, p0, p1

    and-int/lit16 p1, p1, 0xff

    .line 483
    new-instance v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;

    invoke-direct {v2, v0}, Lcom/toolkitdev/security/RuntimeGuard$DerElement;-><init>(Lcom/toolkitdev/security/RuntimeGuard$1;)V

    .line 484
    shr-int/lit8 v3, p1, 0x6

    and-int/lit8 v3, v3, 0x3

    iput v3, v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->tagClass:I

    .line 485
    and-int/lit8 v3, p1, 0x20

    const/4 v4, 0x0

    if-eqz v3, :cond_1

    const/4 v3, 0x1

    goto :goto_0

    :cond_1
    const/4 v3, 0x0

    :goto_0
    iput-boolean v3, v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->constructed:Z

    .line 486
    const/16 v3, 0x1f

    and-int/2addr p1, v3

    .line 487
    if-ne p1, v3, :cond_3

    .line 488
    nop

    .line 489
    const/4 p1, 0x0

    const/4 v3, 0x0

    .line 490
    :goto_1
    if-ge v1, p2, :cond_3

    add-int/lit8 v5, v3, 0x1

    const/4 v6, 0x5

    if-ge v3, v6, :cond_3

    .line 491
    add-int/lit8 v3, v1, 0x1

    aget-byte v1, p0, v1

    and-int/lit16 v1, v1, 0xff

    .line 492
    shl-int/lit8 p1, p1, 0x7

    and-int/lit8 v6, v1, 0x7f

    or-int/2addr p1, v6

    .line 493
    and-int/lit16 v1, v1, 0x80

    if-nez v1, :cond_2

    move v1, v3

    goto :goto_2

    .line 494
    :cond_2
    move v1, v3

    move v3, v5

    goto :goto_1

    .line 496
    :cond_3
    :goto_2
    iput p1, v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->tagNumber:I

    .line 497
    if-lt v1, p2, :cond_4

    return-object v0

    .line 499
    :cond_4
    add-int/lit8 p1, v1, 0x1

    aget-byte v1, p0, v1

    and-int/lit16 v1, v1, 0xff

    .line 501
    and-int/lit16 v3, v1, 0x80

    if-nez v3, :cond_5

    .line 502
    goto :goto_4

    .line 504
    :cond_5
    and-int/lit8 v1, v1, 0x7f

    .line 505
    if-eqz v1, :cond_a

    const/4 v3, 0x4

    if-gt v1, v3, :cond_a

    add-int v3, p1, v1

    if-le v3, p2, :cond_6

    goto :goto_6

    .line 506
    :cond_6
    nop

    .line 507
    const/4 v3, 0x0

    :goto_3
    if-ge v4, v1, :cond_7

    .line 508
    shl-int/lit8 v3, v3, 0x8

    add-int/lit8 v5, p1, 0x1

    aget-byte p1, p0, p1

    and-int/lit16 p1, p1, 0xff

    or-int/2addr v3, p1

    .line 507
    add-int/lit8 v4, v4, 0x1

    move p1, v5

    goto :goto_3

    :cond_7
    move v1, v3

    .line 511
    :goto_4
    if-ltz v1, :cond_9

    add-int p0, p1, v1

    if-le p0, p2, :cond_8

    goto :goto_5

    .line 512
    :cond_8
    iput p1, v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    .line 513
    iput v1, v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    .line 514
    iput p0, v2, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->nextPos:I

    .line 515
    return-object v2

    .line 511
    :cond_9
    :goto_5
    return-object v0

    .line 505
    :cond_a
    :goto_6
    return-object v0
.end method

.method private static readDerInt([BLcom/toolkitdev/security/RuntimeGuard$DerElement;)I
    .locals 3

    .line 519
    nop

    .line 520
    const/4 v0, 0x0

    const/4 v1, 0x0

    :goto_0
    iget v2, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valLen:I

    if-ge v0, v2, :cond_0

    .line 521
    shl-int/lit8 v1, v1, 0x8

    iget v2, p1, Lcom/toolkitdev/security/RuntimeGuard$DerElement;->valStart:I

    add-int/2addr v2, v0

    aget-byte v2, p0, v2

    and-int/lit16 v2, v2, 0xff

    or-int/2addr v1, v2

    .line 520
    add-int/lit8 v0, v0, 0x1

    goto :goto_0

    .line 523
    :cond_0
    return v1
.end method

.method private static scheduleAsyncSecurityCheck(Landroid/content/Context;Z)V
    .locals 8

    .line 1481
    if-nez p0, :cond_0

    return-void

    .line 1482
    :cond_0
    invoke-virtual {p0}, Landroid/content/Context;->getApplicationContext()Landroid/content/Context;

    move-result-object v0

    if-eqz v0, :cond_1

    invoke-virtual {p0}, Landroid/content/Context;->getApplicationContext()Landroid/content/Context;

    move-result-object v0

    goto :goto_0

    :cond_1
    move-object v0, p0

    .line 1483
    :goto_0
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v1

    .line 1486
    sget-object v3, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    if-eqz v3, :cond_2

    .line 1487
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    invoke-static {p0, v0, p1}, Lcom/toolkitdev/security/RuntimeGuard;->handleThreatResult(Landroid/content/Context;Ljava/lang/String;Z)V

    .line 1488
    return-void

    .line 1492
    :cond_2
    sget-wide v3, Lcom/toolkitdev/security/RuntimeGuard;->sLastDeepScanElapsedMs:J

    const-wide/16 v5, 0x0

    cmp-long v7, v3, v5

    if-lez v7, :cond_4

    sget-wide v3, Lcom/toolkitdev/security/RuntimeGuard;->sLastDeepScanElapsedMs:J

    sub-long/2addr v1, v3

    sget-wide v3, Lcom/toolkitdev/security/RuntimeGuard;->sScanCooldownMs:J

    cmp-long v5, v1, v3

    if-gez v5, :cond_4

    .line 1493
    sget v0, Lcom/toolkitdev/security/RuntimeGuard;->sPolicyMask:I

    and-int/lit8 v0, v0, 0x20

    if-eqz v0, :cond_3

    invoke-static {}, Landroid/os/Debug;->isDebuggerConnected()Z

    move-result v0

    if-eqz v0, :cond_3

    .line 1494
    const-string v0, "Debugger / Tracer aktif terdeteksi pada proses aplikasi"

    sput-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    .line 1495
    sget-object v0, Lcom/toolkitdev/security/RuntimeGuard;->sLastThreatResult:Ljava/lang/String;

    invoke-static {p0, v0, p1}, Lcom/toolkitdev/security/RuntimeGuard;->handleThreatResult(Landroid/content/Context;Ljava/lang/String;Z)V

    .line 1497
    :cond_3
    return-void

    .line 1501
    :cond_4
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartSettled:Ljava/util/concurrent/atomic/AtomicBoolean;

    invoke-virtual {v1}, Ljava/util/concurrent/atomic/AtomicBoolean;->get()Z

    move-result v1

    if-nez v1, :cond_5

    .line 1502
    return-void

    .line 1505
    :cond_5
    sget-object v1, Lcom/toolkitdev/security/RuntimeGuard;->sScanInFlight:Ljava/util/concurrent/atomic/AtomicBoolean;

    const/4 v2, 0x0

    const/4 v3, 0x1

    invoke-virtual {v1, v2, v3}, Ljava/util/concurrent/atomic/AtomicBoolean;->compareAndSet(ZZ)Z

    move-result v1

    if-nez v1, :cond_6

    .line 1506
    return-void

    .line 1509
    :cond_6
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->getGuardExecutor()Ljava/util/concurrent/ExecutorService;

    move-result-object v1

    new-instance v2, Lcom/toolkitdev/security/RuntimeGuard$8;

    invoke-direct {v2, v0, p0, p1}, Lcom/toolkitdev/security/RuntimeGuard$8;-><init>(Landroid/content/Context;Landroid/content/Context;Z)V

    invoke-interface {v1, v2}, Ljava/util/concurrent/ExecutorService;->execute(Ljava/lang/Runnable;)V

    .line 1541
    return-void
.end method

.method private static scheduleFailsafeKill(Landroid/app/Activity;)V
    .locals 5

    .line 1452
    sget-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sKillScheduled:Z

    if-eqz v0, :cond_0

    return-void

    .line 1453
    :cond_0
    const/4 v0, 0x1

    sput-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sKillScheduled:Z

    .line 1455
    :try_start_0
    new-instance v1, Landroid/os/Handler;

    invoke-static {}, Landroid/os/Looper;->getMainLooper()Landroid/os/Looper;

    move-result-object v2

    invoke-direct {v1, v2}, Landroid/os/Handler;-><init>(Landroid/os/Looper;)V

    new-instance v2, Lcom/toolkitdev/security/RuntimeGuard$6;

    invoke-direct {v2, p0}, Lcom/toolkitdev/security/RuntimeGuard$6;-><init>(Landroid/app/Activity;)V

    const-wide/16 v3, 0x1770

    invoke-virtual {v1, v2, v3, v4}, Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    .line 1461
    :catchall_0
    move-exception p0

    :goto_0
    nop

    .line 1464
    :try_start_1
    new-instance p0, Ljava/lang/Thread;

    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$7;

    invoke-direct {v1}, Lcom/toolkitdev/security/RuntimeGuard$7;-><init>()V

    invoke-direct {p0, v1}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;)V

    .line 1471
    invoke-virtual {p0, v0}, Ljava/lang/Thread;->setDaemon(Z)V

    .line 1472
    invoke-virtual {p0}, Ljava/lang/Thread;->start()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    goto :goto_1

    .line 1473
    :catchall_1
    move-exception p0

    :goto_1
    nop

    .line 1474
    return-void
.end method

.method private static scheduleTelemetryPush(Landroid/content/Context;Ljava/lang/String;)V
    .locals 7

    .line 1220
    sget-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sPerfMonitorEnabled:Z

    if-eqz v0, :cond_3

    if-nez p0, :cond_0

    goto :goto_0

    .line 1221
    :cond_0
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v0

    .line 1222
    const-string v2, "cold_start"

    invoke-virtual {v2, p1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v2

    if-eqz v2, :cond_1

    .line 1223
    sget-object v2, Lcom/toolkitdev/security/RuntimeGuard;->sColdStartTelemetrySent:Ljava/util/concurrent/atomic/AtomicBoolean;

    const/4 v3, 0x0

    const/4 v4, 0x1

    invoke-virtual {v2, v3, v4}, Ljava/util/concurrent/atomic/AtomicBoolean;->compareAndSet(ZZ)Z

    move-result v2

    if-nez v2, :cond_2

    return-void

    .line 1224
    :cond_1
    sget-wide v2, Lcom/toolkitdev/security/RuntimeGuard;->sLastTelemetryPushElapsedMs:J

    sub-long v2, v0, v2

    const-wide/32 v4, 0xea60

    cmp-long v6, v2, v4

    if-gez v6, :cond_2

    .line 1225
    return-void

    .line 1227
    :cond_2
    sput-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sLastTelemetryPushElapsedMs:J

    .line 1229
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->getGuardExecutor()Ljava/util/concurrent/ExecutorService;

    move-result-object v0

    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$5;

    invoke-direct {v1, p0, p1}, Lcom/toolkitdev/security/RuntimeGuard$5;-><init>(Landroid/content/Context;Ljava/lang/String;)V

    invoke-interface {v0, v1}, Ljava/util/concurrent/ExecutorService;->execute(Ljava/lang/Runnable;)V

    .line 1258
    return-void

    .line 1220
    :cond_3
    :goto_0
    return-void
.end method

.method public static setCurrentUserId(Ljava/lang/String;)V
    .locals 2

    .line 831
    if-nez p0, :cond_0

    const-string p0, ""

    goto :goto_0

    :cond_0
    invoke-virtual {p0}, Ljava/lang/String;->trim()Ljava/lang/String;

    move-result-object p0

    :goto_0
    sput-object p0, Lcom/toolkitdev/security/RuntimeGuard;->sCurrentUserId:Ljava/lang/String;

    .line 832
    const-wide/16 v0, 0x0

    sput-wide v0, Lcom/toolkitdev/security/RuntimeGuard;->sLastDeepScanElapsedMs:J

    .line 833
    return-void
.end method

.method private static terminateActivityAndApp(Landroid/app/Activity;)V
    .locals 1

    .line 1402
    if-eqz p0, :cond_0

    .line 1404
    :try_start_0
    invoke-virtual {p0}, Landroid/app/Activity;->finishAffinity()V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 1407
    goto :goto_0

    .line 1405
    :catchall_0
    move-exception v0

    .line 1406
    :try_start_1
    invoke-virtual {p0}, Landroid/app/Activity;->finish()V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    goto :goto_0

    :catchall_1
    move-exception p0

    .line 1409
    :cond_0
    :goto_0
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->terminateApp()V

    .line 1410
    return-void
.end method

.method public static terminateApp()V
    .locals 2

    .line 1386
    :try_start_0
    sget-boolean v0, Lcom/toolkitdev/security/RuntimeGuard;->sNativeLoaded:Z

    if-eqz v0, :cond_0

    .line 1387
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->nativeHardTerminate()V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    .line 1389
    :catchall_0
    move-exception v0

    :cond_0
    :goto_0
    nop

    .line 1391
    :try_start_1
    invoke-static {}, Landroid/os/Process;->myPid()I

    move-result v0

    invoke-static {v0}, Landroid/os/Process;->killProcess(I)V
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    goto :goto_1

    .line 1392
    :catchall_1
    move-exception v0

    :goto_1
    nop

    .line 1394
    const/4 v0, 0x1

    :try_start_2
    invoke-static {}, Ljava/lang/Runtime;->getRuntime()Ljava/lang/Runtime;

    move-result-object v1

    invoke-virtual {v1, v0}, Ljava/lang/Runtime;->halt(I)V
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    goto :goto_2

    .line 1395
    :catchall_2
    move-exception v1

    :goto_2
    nop

    .line 1397
    :try_start_3
    invoke-static {v0}, Ljava/lang/System;->exit(I)V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_3

    .line 1398
    :goto_3
    goto :goto_4

    :catchall_3
    move-exception v0

    goto :goto_3

    .line 1399
    :goto_4
    return-void
.end method

.method private static toHexLower([B)Ljava/lang/String;
    .locals 6

    .line 247
    if-nez p0, :cond_0

    const-string p0, ""

    return-object p0

    .line 248
    :cond_0
    const-string v0, "0123456789abcdef"

    invoke-virtual {v0}, Ljava/lang/String;->toCharArray()[C

    move-result-object v0

    .line 249
    array-length v1, p0

    mul-int/lit8 v1, v1, 0x2

    new-array v1, v1, [C

    .line 250
    const/4 v2, 0x0

    :goto_0
    array-length v3, p0

    if-ge v2, v3, :cond_1

    .line 251
    aget-byte v3, p0, v2

    and-int/lit16 v3, v3, 0xff

    .line 252
    mul-int/lit8 v4, v2, 0x2

    ushr-int/lit8 v5, v3, 0x4

    aget-char v5, v0, v5

    aput-char v5, v1, v4

    .line 253
    add-int/lit8 v4, v4, 0x1

    and-int/lit8 v3, v3, 0xf

    aget-char v3, v0, v3

    aput-char v3, v1, v4

    .line 250
    add-int/lit8 v2, v2, 0x1

    goto :goto_0

    .line 255
    :cond_1
    new-instance p0, Ljava/lang/String;

    invoke-direct {p0, v1}, Ljava/lang/String;-><init>([C)V

    return-object p0
.end method
