.class Lcom/toolkitdev/security/RuntimeGuard$12;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/lang/Runnable;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard;->install(Landroid/content/Context;)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# direct methods
.method constructor <init>()V
    .locals 0

    .line 1596
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public run()V
    .locals 2

    .line 1599
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$500()Ljava/util/concurrent/atomic/AtomicBoolean;

    move-result-object v0

    invoke-virtual {v0}, Ljava/util/concurrent/atomic/AtomicBoolean;->get()Z

    move-result v0

    if-nez v0, :cond_0

    .line 1600
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$500()Ljava/util/concurrent/atomic/AtomicBoolean;

    move-result-object v0

    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Ljava/util/concurrent/atomic/AtomicBoolean;->set(Z)V

    .line 1601
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$2100()Landroid/content/Context;

    move-result-object v0

    invoke-static {v0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->access$600(Landroid/content/Context;Z)V

    .line 1603
    :cond_0
    return-void
.end method
