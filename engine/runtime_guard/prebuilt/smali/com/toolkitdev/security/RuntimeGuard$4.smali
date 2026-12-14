.class Lcom/toolkitdev/security/RuntimeGuard$4;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/lang/Runnable;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard;->attachFrameMetricsMonitor(Landroid/app/Activity;)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic val$listener:Landroid/view/Window$OnFrameMetricsAvailableListener;

.field final synthetic val$w:Landroid/view/Window;


# direct methods
.method constructor <init>(Landroid/view/Window;Landroid/view/Window$OnFrameMetricsAvailableListener;)V
    .locals 0
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "()V"
        }
    .end annotation

    .line 1085
    iput-object p1, p0, Lcom/toolkitdev/security/RuntimeGuard$4;->val$w:Landroid/view/Window;

    iput-object p2, p0, Lcom/toolkitdev/security/RuntimeGuard$4;->val$listener:Landroid/view/Window$OnFrameMetricsAvailableListener;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public run()V
    .locals 2

    .line 1088
    :try_start_0
    iget-object v0, p0, Lcom/toolkitdev/security/RuntimeGuard$4;->val$w:Landroid/view/Window;

    iget-object v1, p0, Lcom/toolkitdev/security/RuntimeGuard$4;->val$listener:Landroid/view/Window$OnFrameMetricsAvailableListener;

    invoke-virtual {v0, v1}, Landroid/view/Window;->removeOnFrameMetricsAvailableListener(Landroid/view/Window$OnFrameMetricsAvailableListener;)V
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_0

    goto :goto_0

    :catchall_0
    move-exception v0

    .line 1089
    :goto_0
    return-void
.end method
