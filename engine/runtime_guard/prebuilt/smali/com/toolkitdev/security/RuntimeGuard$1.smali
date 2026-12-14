.class Lcom/toolkitdev/security/RuntimeGuard$1;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/util/concurrent/ThreadFactory;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard;->getGuardExecutor()Ljava/util/concurrent/ExecutorService;
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# direct methods
.method constructor <init>()V
    .locals 0

    .line 164
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public newThread(Ljava/lang/Runnable;)Ljava/lang/Thread;
    .locals 2

    .line 167
    new-instance v0, Ljava/lang/Thread;

    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$1$1;

    invoke-direct {v1, p0, p1}, Lcom/toolkitdev/security/RuntimeGuard$1$1;-><init>(Lcom/toolkitdev/security/RuntimeGuard$1;Ljava/lang/Runnable;)V

    const-string p1, "tkd-guard-bg"

    invoke-direct {v0, v1, p1}, Ljava/lang/Thread;-><init>(Ljava/lang/Runnable;Ljava/lang/String;)V

    .line 176
    const/4 p1, 0x1

    invoke-virtual {v0, p1}, Ljava/lang/Thread;->setDaemon(Z)V

    .line 177
    invoke-virtual {v0, p1}, Ljava/lang/Thread;->setPriority(I)V

    .line 178
    return-object v0
.end method
