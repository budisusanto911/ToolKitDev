.class Lcom/toolkitdev/security/RuntimeGuard$3;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Landroid/view/Window$OnFrameMetricsAvailableListener;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard;->attachFrameMetricsMonitor(Landroid/app/Activity;)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# direct methods
.method constructor <init>()V
    .locals 0

    .line 1070
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public onFrameMetricsAvailable(Landroid/view/Window;Landroid/view/FrameMetrics;I)V
    .locals 2

    .line 1073
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$700()Ljava/util/concurrent/atomic/AtomicInteger;

    move-result-object p1

    invoke-virtual {p1}, Ljava/util/concurrent/atomic/AtomicInteger;->incrementAndGet()I

    .line 1074
    const/16 p1, 0x8

    invoke-virtual {p2, p1}, Landroid/view/FrameMetrics;->getMetric(I)J

    move-result-wide p1

    .line 1075
    const-wide/32 v0, 0x29b92700

    cmp-long p3, p1, v0

    if-lez p3, :cond_0

    .line 1076
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$800()Ljava/util/concurrent/atomic/AtomicInteger;

    move-result-object p1

    invoke-virtual {p1}, Ljava/util/concurrent/atomic/AtomicInteger;->incrementAndGet()I

    .line 1077
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$900()Ljava/util/concurrent/atomic/AtomicInteger;

    move-result-object p1

    invoke-virtual {p1}, Ljava/util/concurrent/atomic/AtomicInteger;->incrementAndGet()I

    goto :goto_0

    .line 1078
    :cond_0
    const-wide/32 v0, 0xfe502b

    cmp-long p3, p1, v0

    if-lez p3, :cond_1

    .line 1079
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$900()Ljava/util/concurrent/atomic/AtomicInteger;

    move-result-object p1

    invoke-virtual {p1}, Ljava/util/concurrent/atomic/AtomicInteger;->incrementAndGet()I

    .line 1081
    :cond_1
    :goto_0
    return-void
.end method
