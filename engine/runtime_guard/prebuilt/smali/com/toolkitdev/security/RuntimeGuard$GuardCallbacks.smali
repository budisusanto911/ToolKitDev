.class public final Lcom/toolkitdev/security/RuntimeGuard$GuardCallbacks;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Landroid/app/Application$ActivityLifecycleCallbacks;


# annotations
.annotation system Ldalvik/annotation/EnclosingClass;
    value = Lcom/toolkitdev/security/RuntimeGuard;
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x19
    name = "GuardCallbacks"
.end annotation


# direct methods
.method public constructor <init>()V
    .locals 0

    .line 1627
    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public onActivityCreated(Landroid/app/Activity;Landroid/os/Bundle;)V
    .locals 0

    .line 1630
    new-instance p2, Ljava/lang/ref/WeakReference;

    invoke-direct {p2, p1}, Ljava/lang/ref/WeakReference;-><init>(Ljava/lang/Object;)V

    invoke-static {p2}, Lcom/toolkitdev/security/RuntimeGuard;->access$1802(Ljava/lang/ref/WeakReference;)Ljava/lang/ref/WeakReference;

    .line 1631
    invoke-static {p1}, Lcom/toolkitdev/security/RuntimeGuard;->access$2200(Landroid/app/Activity;)V

    .line 1632
    return-void
.end method

.method public onActivityDestroyed(Landroid/app/Activity;)V
    .locals 0

    .line 1657
    return-void
.end method

.method public onActivityPaused(Landroid/app/Activity;)V
    .locals 0

    .line 1646
    return-void
.end method

.method public onActivityResumed(Landroid/app/Activity;)V
    .locals 1

    .line 1641
    new-instance v0, Ljava/lang/ref/WeakReference;

    invoke-direct {v0, p1}, Ljava/lang/ref/WeakReference;-><init>(Ljava/lang/Object;)V

    invoke-static {v0}, Lcom/toolkitdev/security/RuntimeGuard;->access$1802(Ljava/lang/ref/WeakReference;)Ljava/lang/ref/WeakReference;

    .line 1642
    const/4 v0, 0x1

    invoke-static {p1, v0}, Lcom/toolkitdev/security/RuntimeGuard;->access$600(Landroid/content/Context;Z)V

    .line 1643
    return-void
.end method

.method public onActivitySaveInstanceState(Landroid/app/Activity;Landroid/os/Bundle;)V
    .locals 0

    .line 1654
    return-void
.end method

.method public onActivityStarted(Landroid/app/Activity;)V
    .locals 0

    .line 1637
    return-void
.end method

.method public onActivityStopped(Landroid/app/Activity;)V
    .locals 1

    .line 1650
    invoke-virtual {p1}, Landroid/app/Activity;->getApplicationContext()Landroid/content/Context;

    move-result-object p1

    const-string v0, "background_snapshot"

    invoke-static {p1, v0}, Lcom/toolkitdev/security/RuntimeGuard;->access$1700(Landroid/content/Context;Ljava/lang/String;)V

    .line 1651
    return-void
.end method
