.class Lcom/toolkitdev/security/RuntimeGuard$2$1$1;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/lang/Runnable;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard$2$1;->queueIdle()Z
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic this$1:Lcom/toolkitdev/security/RuntimeGuard$2$1;


# direct methods
.method constructor <init>(Lcom/toolkitdev/security/RuntimeGuard$2$1;)V
    .locals 0
    .annotation system Ldalvik/annotation/MethodParameters;
        accessFlags = {
            0x8010
        }
        names = {
            null
        }
    .end annotation

    .line 1045
    iput-object p1, p0, Lcom/toolkitdev/security/RuntimeGuard$2$1$1;->this$1:Lcom/toolkitdev/security/RuntimeGuard$2$1;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public run()V
    .locals 2

    .line 1048
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$500()Ljava/util/concurrent/atomic/AtomicBoolean;

    move-result-object v0

    const/4 v1, 0x1

    invoke-virtual {v0, v1}, Ljava/util/concurrent/atomic/AtomicBoolean;->set(Z)V

    .line 1049
    iget-object v0, p0, Lcom/toolkitdev/security/RuntimeGuard$2$1$1;->this$1:Lcom/toolkitdev/security/RuntimeGuard$2$1;

    iget-object v0, v0, Lcom/toolkitdev/security/RuntimeGuard$2$1;->val$appCtx:Landroid/content/Context;

    invoke-static {v0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->access$600(Landroid/content/Context;Z)V

    .line 1050
    return-void
.end method
