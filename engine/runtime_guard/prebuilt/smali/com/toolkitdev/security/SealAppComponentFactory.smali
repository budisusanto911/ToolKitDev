.class public final Lcom/toolkitdev/security/SealAppComponentFactory;
.super Landroid/app/AppComponentFactory;
.source "SealAppComponentFactory.java"


# static fields
.field private static final TAG:Ljava/lang/String; = "ToolKitDevGuard"

.field private static volatile sDelegateFactory:Landroid/app/AppComponentFactory;

.field private static volatile sNativeLoaded:Z

.field private static volatile sOriginalFactoryClass:Ljava/lang/String;

.field private static volatile sSealedLoader:Ljava/lang/ClassLoader;


# direct methods
.method static constructor <clinit>()V
    .locals 1

    .line 39
    const/4 v0, 0x0

    sput-boolean v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sNativeLoaded:Z

    .line 40
    const/4 v0, 0x0

    sput-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 41
    sput-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    .line 42
    sput-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;

    return-void
.end method

.method public constructor <init>()V
    .locals 0

    .line 35
    invoke-direct {p0}, Landroid/app/AppComponentFactory;-><init>()V

    return-void
.end method

.method private static buildNativeLibSearchPath(Landroid/content/pm/ApplicationInfo;)Ljava/lang/String;
    .locals 12

    .line 76
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    .line 77
    const/4 v1, 0x0

    if-eqz p0, :cond_e

    .line 78
    iget-object v2, p0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    if-eqz v2, :cond_0

    iget-object v2, p0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    invoke-virtual {v2}, Ljava/lang/String;->isEmpty()Z

    move-result v2

    if-nez v2, :cond_0

    .line 79
    iget-object v2, p0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    invoke-virtual {v0, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    .line 81
    :cond_0
    nop

    .line 82
    sget v2, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v3, 0x17

    if-lt v2, v3, :cond_2

    .line 83
    invoke-static {}, Landroid/os/Process;->is64Bit()Z

    move-result v2

    if-eqz v2, :cond_1

    sget-object v2, Landroid/os/Build;->SUPPORTED_64_BIT_ABIS:[Ljava/lang/String;

    goto :goto_0

    :cond_1
    sget-object v2, Landroid/os/Build;->SUPPORTED_32_BIT_ABIS:[Ljava/lang/String;

    goto :goto_0

    .line 82
    :cond_2
    move-object v2, v1

    .line 85
    :goto_0
    if-eqz v2, :cond_3

    array-length v3, v2

    if-nez v3, :cond_4

    .line 86
    :cond_3
    sget-object v2, Landroid/os/Build;->SUPPORTED_ABIS:[Ljava/lang/String;

    .line 88
    :cond_4
    const-string v3, "!/lib/"

    const/4 v4, 0x0

    if-eqz v2, :cond_8

    iget-object v5, p0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    if-eqz v5, :cond_8

    iget-object v5, p0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    invoke-virtual {v5}, Ljava/lang/String;->isEmpty()Z

    move-result v5

    if-nez v5, :cond_8

    .line 89
    array-length v5, v2

    const/4 v6, 0x0

    :goto_1
    if-ge v6, v5, :cond_8

    aget-object v7, v2, v6

    .line 90
    if-eqz v7, :cond_7

    invoke-virtual {v7}, Ljava/lang/String;->isEmpty()Z

    move-result v8

    if-eqz v8, :cond_5

    goto :goto_2

    .line 91
    :cond_5
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->length()I

    move-result v8

    if-lez v8, :cond_6

    sget-object v8, Ljava/io/File;->pathSeparator:Ljava/lang/String;

    invoke-virtual {v0, v8}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    .line 92
    :cond_6
    iget-object v8, p0, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    invoke-virtual {v0, v8}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v8

    invoke-virtual {v8, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v8

    invoke-virtual {v8, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    .line 89
    :cond_7
    :goto_2
    add-int/lit8 v6, v6, 0x1

    goto :goto_1

    .line 95
    :cond_8
    if-eqz v2, :cond_e

    iget-object v5, p0, Landroid/content/pm/ApplicationInfo;->splitSourceDirs:[Ljava/lang/String;

    if-eqz v5, :cond_e

    .line 96
    iget-object p0, p0, Landroid/content/pm/ApplicationInfo;->splitSourceDirs:[Ljava/lang/String;

    array-length v5, p0

    const/4 v6, 0x0

    :goto_3
    if-ge v6, v5, :cond_e

    aget-object v7, p0, v6

    .line 97
    if-eqz v7, :cond_d

    invoke-virtual {v7}, Ljava/lang/String;->isEmpty()Z

    move-result v8

    if-eqz v8, :cond_9

    goto :goto_6

    .line 98
    :cond_9
    array-length v8, v2

    const/4 v9, 0x0

    :goto_4
    if-ge v9, v8, :cond_d

    aget-object v10, v2, v9

    .line 99
    if-eqz v10, :cond_c

    invoke-virtual {v10}, Ljava/lang/String;->isEmpty()Z

    move-result v11

    if-eqz v11, :cond_a

    goto :goto_5

    .line 100
    :cond_a
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->length()I

    move-result v11

    if-lez v11, :cond_b

    sget-object v11, Ljava/io/File;->pathSeparator:Ljava/lang/String;

    invoke-virtual {v0, v11}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    .line 101
    :cond_b
    invoke-virtual {v0, v7}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v11

    invoke-virtual {v11, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v11

    invoke-virtual {v11, v10}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    .line 98
    :cond_c
    :goto_5
    add-int/lit8 v9, v9, 0x1

    goto :goto_4

    .line 96
    :cond_d
    :goto_6
    add-int/lit8 v6, v6, 0x1

    goto :goto_3

    .line 106
    :cond_e
    invoke-virtual {v0}, Ljava/lang/StringBuilder;->length()I

    move-result p0

    if-lez p0, :cond_f

    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v1

    :cond_f
    return-object v1
.end method

.method private static ensureNativeLoaded(Landroid/content/pm/ApplicationInfo;)V
    .locals 6

    .line 51
    sget-boolean v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sNativeLoaded:Z

    if-eqz v0, :cond_0

    return-void

    .line 52
    :cond_0
    const-class v0, Lcom/toolkitdev/security/SealAppComponentFactory;

    monitor-enter v0

    .line 53
    :try_start_0
    sget-boolean v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sNativeLoaded:Z

    if-eqz v1, :cond_1

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_2

    return-void

    .line 55
    :cond_1
    const/4 v1, 0x1

    :try_start_1
    const-string v2, "tkdguard"

    invoke-static {v2}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V

    .line 56
    sput-boolean v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sNativeLoaded:Z
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_0

    .line 57
    :try_start_2
    monitor-exit v0

    return-void

    .line 58
    :catchall_0
    move-exception v2

    .line 59
    const-string v3, "ToolKitDevGuard"

    new-instance v4, Ljava/lang/StringBuilder;

    invoke-direct {v4}, Ljava/lang/StringBuilder;-><init>()V

    const-string v5, "AppSealing: System.loadLibrary fallback triggered: "

    invoke-virtual {v4, v5}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v4

    invoke-virtual {v2}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v2

    invoke-virtual {v4, v2}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v2

    invoke-static {v3, v2}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    .line 61
    if-eqz p0, :cond_3

    iget-object v2, p0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_2

    if-eqz v2, :cond_3

    .line 63
    :try_start_3
    new-instance v2, Ljava/io/File;

    iget-object p0, p0, Landroid/content/pm/ApplicationInfo;->nativeLibraryDir:Ljava/lang/String;

    const-string v3, "libtkdguard.so"

    invoke-direct {v2, p0, v3}, Ljava/io/File;-><init>(Ljava/lang/String;Ljava/lang/String;)V

    .line 64
    invoke-virtual {v2}, Ljava/io/File;->exists()Z

    move-result p0

    if-eqz p0, :cond_2

    .line 65
    invoke-virtual {v2}, Ljava/io/File;->getAbsolutePath()Ljava/lang/String;

    move-result-object p0

    invoke-static {p0}, Ljava/lang/System;->load(Ljava/lang/String;)V

    .line 66
    sput-boolean v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sNativeLoaded:Z
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    .line 70
    :cond_2
    goto :goto_0

    .line 68
    :catchall_1
    move-exception p0

    .line 69
    :try_start_4
    const-string v1, "ToolKitDevGuard"

    new-instance v2, Ljava/lang/StringBuilder;

    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V

    const-string v3, "AppSealing: native load failed: "

    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v2

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object p0

    invoke-virtual {v2, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    invoke-static {v1, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;)I

    .line 72
    :cond_3
    :goto_0
    monitor-exit v0

    .line 73
    return-void

    .line 72
    :catchall_2
    move-exception p0

    monitor-exit v0
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_2

    throw p0
.end method

.method private static ensureUnsealedApi28(Ljava/lang/ClassLoader;)V
    .locals 10

    .line 172
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-nez v0, :cond_9

    sget v0, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v1, 0x1d

    if-lt v0, v1, :cond_0

    goto/16 :goto_5

    .line 175
    :cond_0
    const-class v0, Lcom/toolkitdev/security/SealAppComponentFactory;

    monitor-enter v0

    .line 176
    :try_start_0
    sget-object v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v1, :cond_1

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_3

    return-void

    .line 179
    :cond_1
    nop

    .line 180
    :try_start_1
    invoke-virtual {p0}, Ljava/lang/Object;->toString()Ljava/lang/String;

    move-result-object v1

    .line 181
    const-string v2, "zip file \""

    invoke-virtual {v1, v2}, Ljava/lang/String;->indexOf(Ljava/lang/String;)I

    move-result v2

    .line 182
    const/4 v3, 0x0

    if-ltz v2, :cond_2

    .line 183
    add-int/lit8 v2, v2, 0xa

    const/16 v4, 0x22

    invoke-virtual {v1, v4, v2}, Ljava/lang/String;->indexOf(II)I

    move-result v4

    .line 184
    if-le v4, v2, :cond_2

    invoke-virtual {v1, v2, v4}, Ljava/lang/String;->substring(II)Ljava/lang/String;

    move-result-object v1
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_2

    goto :goto_0

    .line 186
    :cond_2
    move-object v1, v3

    :goto_0
    if-nez v1, :cond_3

    :try_start_2
    monitor-exit v0
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_3

    return-void

    .line 187
    :cond_3
    :try_start_3
    const-string v2, ""
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_2

    .line 189
    const/4 v4, 0x0

    :try_start_4
    const-string v5, "android.app.ActivityThread"

    invoke-static {v5}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v5

    .line 190
    const-string v6, "currentPackageName"

    new-array v7, v4, [Ljava/lang/Class;

    invoke-virtual {v5, v6, v7}, Ljava/lang/Class;->getMethod(Ljava/lang/String;[Ljava/lang/Class;)Ljava/lang/reflect/Method;

    move-result-object v5

    new-array v6, v4, [Ljava/lang/Object;

    invoke-virtual {v5, v3, v6}, Ljava/lang/reflect/Method;->invoke(Ljava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v5

    .line 191
    instance-of v6, v5, Ljava/lang/String;

    if-eqz v6, :cond_4

    check-cast v5, Ljava/lang/String;
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_0

    move-object v2, v5

    goto :goto_1

    .line 192
    :catchall_0
    move-exception v5

    :cond_4
    :goto_1
    nop

    .line 194
    :try_start_5
    invoke-static {v3}, Lcom/toolkitdev/security/SealAppComponentFactory;->ensureNativeLoaded(Landroid/content/pm/ApplicationInfo;)V

    .line 195
    sget-boolean v3, Lcom/toolkitdev/security/SealAppComponentFactory;->sNativeLoaded:Z
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_2

    if-nez v3, :cond_5

    :try_start_6
    monitor-exit v0
    :try_end_6
    .catchall {:try_start_6 .. :try_end_6} :catchall_3

    return-void

    .line 196
    :cond_5
    const/4 v3, 0x1

    :try_start_7
    new-array v5, v3, [Ljava/lang/String;

    .line 197
    invoke-static {v1, v2, v5}, Lcom/toolkitdev/security/SealAppComponentFactory;->nativeUnsealFromApk(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;)[Ljava/nio/ByteBuffer;

    move-result-object v1

    .line 198
    if-eqz v1, :cond_8

    array-length v2, v1

    if-nez v2, :cond_6

    goto :goto_3

    .line 199
    :cond_6
    aget-object v2, v5, v4

    if-eqz v2, :cond_7

    aget-object v2, v5, v4

    invoke-virtual {v2}, Ljava/lang/String;->isEmpty()Z

    move-result v2
    :try_end_7
    .catchall {:try_start_7 .. :try_end_7} :catchall_2

    if-nez v2, :cond_7

    .line 201
    :try_start_8
    new-instance v2, Lorg/json/JSONObject;

    aget-object v5, v5, v4

    invoke-direct {v2, v5}, Lorg/json/JSONObject;-><init>(Ljava/lang/String;)V

    .line 202
    const-string v5, "factory"

    const-string v6, ""

    invoke-virtual {v2, v5, v6}, Lorg/json/JSONObject;->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v2

    sput-object v2, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;
    :try_end_8
    .catchall {:try_start_8 .. :try_end_8} :catchall_1

    goto :goto_2

    .line 203
    :catchall_1
    move-exception v2

    :goto_2
    nop

    .line 205
    :cond_7
    :try_start_9
    new-instance v2, Ldalvik/system/InMemoryDexClassLoader;

    invoke-direct {v2, v1, p0}, Ldalvik/system/InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/ClassLoader;)V

    .line 206
    const-string v1, "dalvik.system.BaseDexClassLoader"

    invoke-static {v1}, Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object v1

    const-string v5, "pathList"

    invoke-virtual {v1, v5}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v1

    .line 207
    invoke-virtual {v1, v3}, Ljava/lang/reflect/Field;->setAccessible(Z)V

    .line 208
    invoke-virtual {v1, p0}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v5

    .line 209
    invoke-virtual {v1, v2}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1

    .line 210
    invoke-virtual {v5}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v2

    const-string v6, "dexElements"

    invoke-virtual {v2, v6}, Ljava/lang/Class;->getDeclaredField(Ljava/lang/String;)Ljava/lang/reflect/Field;

    move-result-object v2

    .line 211
    invoke-virtual {v2, v3}, Ljava/lang/reflect/Field;->setAccessible(Z)V

    .line 212
    invoke-virtual {v2, v5}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v3

    .line 213
    invoke-virtual {v2, v1}, Ljava/lang/reflect/Field;->get(Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object v1

    .line 214
    invoke-static {v3}, Ljava/lang/reflect/Array;->getLength(Ljava/lang/Object;)I

    move-result v6

    .line 215
    invoke-static {v1}, Ljava/lang/reflect/Array;->getLength(Ljava/lang/Object;)I

    move-result v7

    .line 216
    invoke-virtual {v3}, Ljava/lang/Object;->getClass()Ljava/lang/Class;

    move-result-object v8

    invoke-virtual {v8}, Ljava/lang/Class;->getComponentType()Ljava/lang/Class;

    move-result-object v8

    add-int v9, v6, v7

    invoke-static {v8, v9}, Ljava/lang/reflect/Array;->newInstance(Ljava/lang/Class;I)Ljava/lang/Object;

    move-result-object v8

    .line 217
    invoke-static {v3, v4, v8, v4, v6}, Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V

    .line 218
    invoke-static {v1, v4, v8, v6, v7}, Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V

    .line 219
    invoke-virtual {v2, v5, v8}, Ljava/lang/reflect/Field;->set(Ljava/lang/Object;Ljava/lang/Object;)V

    .line 220
    sput-object p0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 221
    invoke-static {p0}, Lcom/toolkitdev/security/SealAppComponentFactory;->initDelegateFactory(Ljava/lang/ClassLoader;)V
    :try_end_9
    .catchall {:try_start_9 .. :try_end_9} :catchall_2

    .line 224
    goto :goto_4

    .line 198
    :cond_8
    :goto_3
    :try_start_a
    monitor-exit v0

    return-void

    .line 222
    :catchall_2
    move-exception p0

    .line 223
    const-string v1, "ToolKitDevGuard"

    new-instance v2, Ljava/lang/StringBuilder;

    invoke-direct {v2}, Ljava/lang/StringBuilder;-><init>()V

    const-string v3, "AppSealing API 28 fallback error: "

    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v2

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v3

    invoke-virtual {v2, v3}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v2

    invoke-virtual {v2}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v2

    invoke-static {v1, v2, p0}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    .line 225
    :goto_4
    monitor-exit v0

    .line 226
    return-void

    .line 225
    :catchall_3
    move-exception p0

    monitor-exit v0
    :try_end_a
    .catchall {:try_start_a .. :try_end_a} :catchall_3

    throw p0

    .line 173
    :cond_9
    :goto_5
    return-void
.end method

.method private static initDelegateFactory(Ljava/lang/ClassLoader;)V
    .locals 2

    .line 110
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    if-nez v0, :cond_3

    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;

    if-eqz v0, :cond_3

    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;

    invoke-virtual {v0}, Ljava/lang/String;->isEmpty()Z

    move-result v0

    if-eqz v0, :cond_0

    goto :goto_1

    .line 113
    :cond_0
    const-class v0, Lcom/toolkitdev/security/SealAppComponentFactory;

    invoke-virtual {v0}, Ljava/lang/Class;->getName()Ljava/lang/String;

    move-result-object v0

    sget-object v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;

    invoke-virtual {v0, v1}, Ljava/lang/String;->equals(Ljava/lang/Object;)Z

    move-result v0

    if-eqz v0, :cond_1

    .line 114
    return-void

    .line 117
    :cond_1
    :try_start_0
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;

    invoke-virtual {p0, v0}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;

    move-result-object p0

    .line 118
    const/4 v0, 0x0

    new-array v1, v0, [Ljava/lang/Class;

    invoke-virtual {p0, v1}, Ljava/lang/Class;->getDeclaredConstructor([Ljava/lang/Class;)Ljava/lang/reflect/Constructor;

    move-result-object p0

    new-array v0, v0, [Ljava/lang/Object;

    invoke-virtual {p0, v0}, Ljava/lang/reflect/Constructor;->newInstance([Ljava/lang/Object;)Ljava/lang/Object;

    move-result-object p0

    .line 119
    instance-of v0, p0, Landroid/app/AppComponentFactory;

    if-eqz v0, :cond_2

    .line 120
    check-cast p0, Landroid/app/AppComponentFactory;

    sput-object p0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 124
    :cond_2
    goto :goto_0

    .line 122
    :catchall_0
    move-exception p0

    .line 123
    new-instance v0, Ljava/lang/StringBuilder;

    invoke-direct {v0}, Ljava/lang/StringBuilder;-><init>()V

    const-string v1, "AppSealing: delegate AppComponentFactory skipped ("

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    sget-object v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    const-string v1, "): "

    invoke-virtual {v0, v1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v0

    invoke-virtual {p0}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object p0

    invoke-virtual {v0, p0}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object p0

    invoke-virtual {p0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object p0

    const-string v0, "ToolKitDevGuard"

    invoke-static {v0, p0}, Landroid/util/Log;->w(Ljava/lang/String;Ljava/lang/String;)I

    .line 125
    :goto_0
    return-void

    .line 111
    :cond_3
    :goto_1
    return-void
.end method

.method private static native nativeUnsealFromApk(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;)[Ljava/nio/ByteBuffer;
.end method


# virtual methods
.method public instantiateActivity(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Activity;
    .locals 1
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/InstantiationException;,
            Ljava/lang/IllegalAccessException;,
            Ljava/lang/ClassNotFoundException;
        }
    .end annotation

    .line 242
    invoke-static {p1}, Lcom/toolkitdev/security/SealAppComponentFactory;->ensureUnsealedApi28(Ljava/lang/ClassLoader;)V

    .line 243
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v0, :cond_0

    sget-object p1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 244
    :cond_0
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    if-eqz v0, :cond_1

    .line 245
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    invoke-virtual {v0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateActivity(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Activity;

    move-result-object p1

    return-object p1

    .line 247
    :cond_1
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateActivity(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Activity;

    move-result-object p1

    return-object p1
.end method

.method public instantiateApplication(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/app/Application;
    .locals 1
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/InstantiationException;,
            Ljava/lang/IllegalAccessException;,
            Ljava/lang/ClassNotFoundException;
        }
    .end annotation

    .line 231
    invoke-static {p1}, Lcom/toolkitdev/security/SealAppComponentFactory;->ensureUnsealedApi28(Ljava/lang/ClassLoader;)V

    .line 232
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v0, :cond_0

    sget-object p1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 233
    :cond_0
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    if-eqz v0, :cond_1

    .line 234
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    invoke-virtual {v0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateApplication(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/app/Application;

    move-result-object p1

    return-object p1

    .line 236
    :cond_1
    invoke-super {p0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateApplication(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/app/Application;

    move-result-object p1

    return-object p1
.end method

.method public instantiateClassLoader(Ljava/lang/ClassLoader;Landroid/content/pm/ApplicationInfo;)Ljava/lang/ClassLoader;
    .locals 5

    .line 130
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v0, :cond_0

    .line 131
    sget-object p1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    return-object p1

    .line 133
    :cond_0
    const-class v0, Lcom/toolkitdev/security/SealAppComponentFactory;

    monitor-enter v0

    .line 134
    :try_start_0
    sget-object v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v1, :cond_1

    .line 135
    sget-object p1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    monitor-exit v0
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_2

    return-object p1

    .line 138
    :cond_1
    :try_start_1
    invoke-static {p2}, Lcom/toolkitdev/security/SealAppComponentFactory;->ensureNativeLoaded(Landroid/content/pm/ApplicationInfo;)V

    .line 139
    sget-boolean v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sNativeLoaded:Z

    if-eqz v1, :cond_4

    if-eqz p2, :cond_4

    iget-object v1, p2, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    if-eqz v1, :cond_4

    .line 140
    const/4 v1, 0x1

    new-array v1, v1, [Ljava/lang/String;

    .line 141
    iget-object v2, p2, Landroid/content/pm/ApplicationInfo;->sourceDir:Ljava/lang/String;

    .line 143
    iget-object v3, p2, Landroid/content/pm/ApplicationInfo;->packageName:Ljava/lang/String;

    if-eqz v3, :cond_2

    iget-object v3, p2, Landroid/content/pm/ApplicationInfo;->packageName:Ljava/lang/String;

    goto :goto_0

    :cond_2
    const-string v3, ""

    .line 141
    :goto_0
    invoke-static {v2, v3, v1}, Lcom/toolkitdev/security/SealAppComponentFactory;->nativeUnsealFromApk(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;)[Ljava/nio/ByteBuffer;

    move-result-object v2

    .line 146
    if-eqz v2, :cond_4

    array-length v3, v2

    if-lez v3, :cond_4

    .line 147
    const/4 v3, 0x0

    aget-object v4, v1, v3

    if-eqz v4, :cond_3

    aget-object v4, v1, v3

    invoke-virtual {v4}, Ljava/lang/String;->isEmpty()Z

    move-result v4
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    if-nez v4, :cond_3

    .line 149
    :try_start_2
    new-instance v4, Lorg/json/JSONObject;

    aget-object v1, v1, v3

    invoke-direct {v4, v1}, Lorg/json/JSONObject;-><init>(Ljava/lang/String;)V

    .line 150
    const-string v1, "factory"

    const-string v3, ""

    invoke-virtual {v4, v1, v3}, Lorg/json/JSONObject;->optString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v1

    sput-object v1, Lcom/toolkitdev/security/SealAppComponentFactory;->sOriginalFactoryClass:Ljava/lang/String;
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    goto :goto_1

    .line 151
    :catchall_0
    move-exception v1

    :goto_1
    nop

    .line 153
    :cond_3
    :try_start_3
    invoke-static {p2}, Lcom/toolkitdev/security/SealAppComponentFactory;->buildNativeLibSearchPath(Landroid/content/pm/ApplicationInfo;)Ljava/lang/String;

    move-result-object v1

    .line 154
    new-instance v3, Ldalvik/system/InMemoryDexClassLoader;

    invoke-direct {v3, v2, v1, p1}, Ldalvik/system/InMemoryDexClassLoader;-><init>([Ljava/nio/ByteBuffer;Ljava/lang/String;Ljava/lang/ClassLoader;)V

    .line 155
    sput-object v3, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 156
    invoke-static {v3}, Lcom/toolkitdev/security/SealAppComponentFactory;->initDelegateFactory(Ljava/lang/ClassLoader;)V
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_1

    .line 157
    :try_start_4
    monitor-exit v0

    return-object v3

    .line 162
    :cond_4
    goto :goto_2

    .line 160
    :catchall_1
    move-exception v1

    .line 161
    const-string v2, "ToolKitDevGuard"

    new-instance v3, Ljava/lang/StringBuilder;

    invoke-direct {v3}, Ljava/lang/StringBuilder;-><init>()V

    const-string v4, "AppSealing: instantiateClassLoader error: "

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {v1}, Ljava/lang/Throwable;->getMessage()Ljava/lang/String;

    move-result-object v4

    invoke-virtual {v3, v4}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;

    move-result-object v3

    invoke-virtual {v3}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;

    move-result-object v3

    invoke-static {v2, v3, v1}, Landroid/util/Log;->e(Ljava/lang/String;Ljava/lang/String;Ljava/lang/Throwable;)I

    .line 163
    :goto_2
    monitor-exit v0
    :try_end_4
    .catchall {:try_start_4 .. :try_end_4} :catchall_2

    .line 164
    invoke-super {p0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateClassLoader(Ljava/lang/ClassLoader;Landroid/content/pm/ApplicationInfo;)Ljava/lang/ClassLoader;

    move-result-object p1

    return-object p1

    .line 163
    :catchall_2
    move-exception p1

    :try_start_5
    monitor-exit v0
    :try_end_5
    .catchall {:try_start_5 .. :try_end_5} :catchall_2

    throw p1
.end method

.method public instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;
    .locals 1
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/InstantiationException;,
            Ljava/lang/IllegalAccessException;,
            Ljava/lang/ClassNotFoundException;
        }
    .end annotation

    .line 275
    invoke-static {p1}, Lcom/toolkitdev/security/SealAppComponentFactory;->ensureUnsealedApi28(Ljava/lang/ClassLoader;)V

    .line 276
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v0, :cond_0

    sget-object p1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 277
    :cond_0
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    if-eqz v0, :cond_1

    .line 278
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    invoke-virtual {v0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;

    move-result-object p1

    return-object p1

    .line 280
    :cond_1
    invoke-super {p0, p1, p2}, Landroid/app/AppComponentFactory;->instantiateProvider(Ljava/lang/ClassLoader;Ljava/lang/String;)Landroid/content/ContentProvider;

    move-result-object p1

    return-object p1
.end method

.method public instantiateReceiver(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/content/BroadcastReceiver;
    .locals 1
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/InstantiationException;,
            Ljava/lang/IllegalAccessException;,
            Ljava/lang/ClassNotFoundException;
        }
    .end annotation

    .line 253
    invoke-static {p1}, Lcom/toolkitdev/security/SealAppComponentFactory;->ensureUnsealedApi28(Ljava/lang/ClassLoader;)V

    .line 254
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v0, :cond_0

    sget-object p1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 255
    :cond_0
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    if-eqz v0, :cond_1

    .line 256
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    invoke-virtual {v0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateReceiver(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/content/BroadcastReceiver;

    move-result-object p1

    return-object p1

    .line 258
    :cond_1
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateReceiver(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/content/BroadcastReceiver;

    move-result-object p1

    return-object p1
.end method

.method public instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;
    .locals 1
    .annotation system Ldalvik/annotation/Throws;
        value = {
            Ljava/lang/InstantiationException;,
            Ljava/lang/IllegalAccessException;,
            Ljava/lang/ClassNotFoundException;
        }
    .end annotation

    .line 264
    invoke-static {p1}, Lcom/toolkitdev/security/SealAppComponentFactory;->ensureUnsealedApi28(Ljava/lang/ClassLoader;)V

    .line 265
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    if-eqz v0, :cond_0

    sget-object p1, Lcom/toolkitdev/security/SealAppComponentFactory;->sSealedLoader:Ljava/lang/ClassLoader;

    .line 266
    :cond_0
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    if-eqz v0, :cond_1

    .line 267
    sget-object v0, Lcom/toolkitdev/security/SealAppComponentFactory;->sDelegateFactory:Landroid/app/AppComponentFactory;

    invoke-virtual {v0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;

    move-result-object p1

    return-object p1

    .line 269
    :cond_1
    invoke-super {p0, p1, p2, p3}, Landroid/app/AppComponentFactory;->instantiateService(Ljava/lang/ClassLoader;Ljava/lang/String;Landroid/content/Intent;)Landroid/app/Service;

    move-result-object p1

    return-object p1
.end method
