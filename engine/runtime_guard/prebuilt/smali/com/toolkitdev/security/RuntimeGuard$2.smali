.class Lcom/toolkitdev/security/RuntimeGuard$2;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/lang/Runnable;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard;->captureColdStartOnFirstFrame(Landroid/app/Activity;)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic val$activity:Landroid/app/Activity;


# direct methods
.method constructor <init>(Landroid/app/Activity;)V
    .locals 0
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "()V"
        }
    .end annotation

    .line 1021
    iput-object p1, p0, Lcom/toolkitdev/security/RuntimeGuard$2;->val$activity:Landroid/app/Activity;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public run()V
    .locals 9

    .line 1024
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$100()Ljava/util/concurrent/atomic/AtomicBoolean;

    move-result-object v0

    const/4 v1, 0x0

    const/4 v2, 0x1

    invoke-virtual {v0, v1, v2}, Ljava/util/concurrent/atomic/AtomicBoolean;->compareAndSet(ZZ)Z

    move-result v0

    if-eqz v0, :cond_3

    .line 1025
    invoke-static {}, Landroid/os/SystemClock;->elapsedRealtime()J

    move-result-wide v0

    .line 1026
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$200()J

    move-result-wide v2

    .line 1027
    sget v4, Landroid/os/Build$VERSION;->SDK_INT:I

    const/16 v5, 0x18

    const-wide/16 v6, 0x0

    if-lt v4, v5, :cond_1

    .line 1029
    :try_start_0
    invoke-static {}, Landroid/os/Process;->getStartElapsedRealtime()J

    move-result-wide v4
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    .line 1030
    cmp-long v8, v4, v6

    if-lez v8, :cond_0

    cmp-long v8, v4, v0

    if-gtz v8, :cond_0

    .line 1031
    move-wide v2, v4

    .line 1033
    :cond_0
    :goto_0
    goto :goto_1

    :catchall_0
    move-exception v4

    goto :goto_0

    .line 1035
    :cond_1
    :goto_1
    cmp-long v4, v2, v6

    if-lez v4, :cond_2

    cmp-long v4, v0, v2

    if-ltz v4, :cond_2

    sub-long v6, v0, v2

    :cond_2
    invoke-static {v6, v7}, Lcom/toolkitdev/security/RuntimeGuard;->access$302(J)J

    .line 1038
    iget-object v0, p0, Lcom/toolkitdev/security/RuntimeGuard$2;->val$activity:Landroid/app/Activity;

    invoke-static {v0}, Lcom/toolkitdev/security/RuntimeGuard;->access$400(Landroid/app/Activity;)V

    .line 1041
    iget-object v0, p0, Lcom/toolkitdev/security/RuntimeGuard$2;->val$activity:Landroid/app/Activity;

    invoke-virtual {v0}, Landroid/app/Activity;->getApplicationContext()Landroid/content/Context;

    move-result-object v0

    .line 1042
    invoke-static {}, Landroid/os/Looper;->myQueue()Landroid/os/MessageQueue;

    move-result-object v1

    new-instance v2, Lcom/toolkitdev/security/RuntimeGuard$2$1;

    invoke-direct {v2, p0, v0}, Lcom/toolkitdev/security/RuntimeGuard$2$1;-><init>(Lcom/toolkitdev/security/RuntimeGuard$2;Landroid/content/Context;)V

    invoke-virtual {v1, v2}, Landroid/os/MessageQueue;->addIdleHandler(Landroid/os/MessageQueue$IdleHandler;)V

    .line 1056
    :cond_3
    return-void
.end method
