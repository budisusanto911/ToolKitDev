.class Lcom/toolkitdev/security/RuntimeGuard$8;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/lang/Runnable;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard;->scheduleAsyncSecurityCheck(Landroid/content/Context;Z)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic val$appCtx:Landroid/content/Context;

.field final synthetic val$ctx:Landroid/content/Context;

.field final synthetic val$showDialog:Z


# direct methods
.method constructor <init>(Landroid/content/Context;Landroid/content/Context;Z)V
    .locals 0
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "()V"
        }
    .end annotation

    .line 1461
    iput-object p1, p0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$appCtx:Landroid/content/Context;

    iput-object p2, p0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$ctx:Landroid/content/Context;

    iput-boolean p3, p0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$showDialog:Z

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public run()V
    .locals 8

    .line 1465
    const/4 v0, 0x0

    :try_start_0
    iget-object v1, p0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$appCtx:Landroid/content/Context;

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->access$1200(Landroid/content/Context;)V

    .line 1466
    iget-object v1, p0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$appCtx:Landroid/content/Context;

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->access$1300(Landroid/content/Context;)V

    .line 1467
    iget-object v1, p0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$appCtx:Landroid/content/Context;

    invoke-static {v1}, Lcom/toolkitdev/security/RuntimeGuard;->detectThreat(Landroid/content/Context;)Ljava/lang/String;

    move-result-object v1

    .line 1468
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v2

    invoke-static {v2, v3}, Lcom/toolkitdev/security/RuntimeGuard;->access$1402(J)J

    .line 1470
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$1500()J

    move-result-wide v2

    const-wide/16 v4, 0xfa

    cmp-long v6, v2, v4

    if-lez v6, :cond_0

    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$1600()J

    move-result-wide v2

    const-wide/32 v4, 0x927c0

    cmp-long v6, v2, v4

    if-gez v6, :cond_0

    .line 1471
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$1600()J

    move-result-wide v2

    const-wide/16 v6, 0x2

    mul-long v2, v2, v6

    invoke-static {v4, v5, v2, v3}, Ljava/lang/Math;->min(JJ)J

    move-result-wide v2

    invoke-static {v2, v3}, Lcom/toolkitdev/security/RuntimeGuard;->access$1602(J)J

    .line 1474
    :cond_0
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$300()J

    move-result-wide v2

    const-wide/16 v4, 0x0

    cmp-long v6, v2, v4

    if-ltz v6, :cond_1

    .line 1475
    iget-object v2, p0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$appCtx:Landroid/content/Context;

    const-string v3, "cold_start"

    invoke-static {v2, v3}, Lcom/toolkitdev/security/RuntimeGuard;->access$1700(Landroid/content/Context;Ljava/lang/String;)V

    .line 1477
    :cond_1
    if-eqz v1, :cond_2

    .line 1478
    new-instance v2, Landroid/os/Handler;

    invoke-static {}, Landroid/os/Looper;->getMainLooper()Landroid/os/Looper;

    move-result-object v3

    invoke-direct {v2, v3}, Landroid/os/Handler;-><init>(Landroid/os/Looper;)V

    new-instance v3, Lcom/toolkitdev/security/RuntimeGuard$8$1;

    invoke-direct {v3, p0, v1}, Lcom/toolkitdev/security/RuntimeGuard$8$1;-><init>(Lcom/toolkitdev/security/RuntimeGuard$8;Ljava/lang/String;)V

    invoke-virtual {v2, v3}, Landroid/os/Handler;->post(Ljava/lang/Runnable;)Z
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    .line 1487
    :catchall_0
    move-exception v1

    .line 1489
    :cond_2
    :goto_0
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$2000()Ljava/util/concurrent/atomic/AtomicBoolean;

    move-result-object v1

    invoke-virtual {v1, v0}, Ljava/util/concurrent/atomic/AtomicBoolean;->set(Z)V

    .line 1490
    nop

    .line 1491
    return-void
.end method
