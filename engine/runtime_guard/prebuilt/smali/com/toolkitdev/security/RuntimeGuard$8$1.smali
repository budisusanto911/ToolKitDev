.class Lcom/toolkitdev/security/RuntimeGuard$8$1;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/lang/Runnable;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard$8;->run()V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic this$0:Lcom/toolkitdev/security/RuntimeGuard$8;

.field final synthetic val$threat:Ljava/lang/String;


# direct methods
.method constructor <init>(Lcom/toolkitdev/security/RuntimeGuard$8;Ljava/lang/String;)V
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

    .line 1478
    iput-object p1, p0, Lcom/toolkitdev/security/RuntimeGuard$8$1;->this$0:Lcom/toolkitdev/security/RuntimeGuard$8;

    iput-object p2, p0, Lcom/toolkitdev/security/RuntimeGuard$8$1;->val$threat:Ljava/lang/String;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public run()V
    .locals 3

    .line 1481
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$1800()Ljava/lang/ref/WeakReference;

    move-result-object v0

    invoke-virtual {v0}, Ljava/lang/ref/WeakReference;->get()Ljava/lang/Object;

    move-result-object v0

    check-cast v0, Landroid/app/Activity;

    .line 1482
    if-eqz v0, :cond_0

    invoke-virtual {v0}, Landroid/app/Activity;->isFinishing()Z

    move-result v1

    if-nez v1, :cond_0

    goto :goto_0

    :cond_0
    iget-object v0, p0, Lcom/toolkitdev/security/RuntimeGuard$8$1;->this$0:Lcom/toolkitdev/security/RuntimeGuard$8;

    iget-object v0, v0, Lcom/toolkitdev/security/RuntimeGuard$8;->val$ctx:Landroid/content/Context;

    .line 1483
    :goto_0
    iget-object v1, p0, Lcom/toolkitdev/security/RuntimeGuard$8$1;->val$threat:Ljava/lang/String;

    iget-object v2, p0, Lcom/toolkitdev/security/RuntimeGuard$8$1;->this$0:Lcom/toolkitdev/security/RuntimeGuard$8;

    iget-boolean v2, v2, Lcom/toolkitdev/security/RuntimeGuard$8;->val$showDialog:Z

    invoke-static {v0, v1, v2}, Lcom/toolkitdev/security/RuntimeGuard;->access$1900(Landroid/content/Context;Ljava/lang/String;Z)V

    .line 1484
    return-void
.end method
