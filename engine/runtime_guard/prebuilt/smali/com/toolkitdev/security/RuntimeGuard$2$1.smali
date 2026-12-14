.class Lcom/toolkitdev/security/RuntimeGuard$2$1;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Landroid/os/MessageQueue$IdleHandler;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard$2;->run()V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic this$0:Lcom/toolkitdev/security/RuntimeGuard$2;

.field final synthetic val$appCtx:Landroid/content/Context;


# direct methods
.method constructor <init>(Lcom/toolkitdev/security/RuntimeGuard$2;Landroid/content/Context;)V
    .locals 0
    .annotation system Ldalvik/annotation/MethodParameters;
        accessFlags = {
            0x8010,
            0x1010
        }
        names = {
            null,
            null
        }
    .end annotation

    .annotation system Ldalvik/annotation/Signature;
        value = {
            "()V"
        }
    .end annotation

    .line 1042
    iput-object p1, p0, Lcom/toolkitdev/security/RuntimeGuard$2$1;->this$0:Lcom/toolkitdev/security/RuntimeGuard$2;

    iput-object p2, p0, Lcom/toolkitdev/security/RuntimeGuard$2$1;->val$appCtx:Landroid/content/Context;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public queueIdle()Z
    .locals 4

    .line 1045
    new-instance v0, Landroid/os/Handler;

    invoke-static {}, Landroid/os/Looper;->getMainLooper()Landroid/os/Looper;

    move-result-object v1

    invoke-direct {v0, v1}, Landroid/os/Handler;-><init>(Landroid/os/Looper;)V

    new-instance v1, Lcom/toolkitdev/security/RuntimeGuard$2$1$1;

    invoke-direct {v1, p0}, Lcom/toolkitdev/security/RuntimeGuard$2$1$1;-><init>(Lcom/toolkitdev/security/RuntimeGuard$2$1;)V

    const-wide/16 v2, 0x708

    invoke-virtual {v0, v1, v2, v3}, Landroid/os/Handler;->postDelayed(Ljava/lang/Runnable;J)Z

    .line 1052
    const/4 v0, 0x0

    return v0
.end method
