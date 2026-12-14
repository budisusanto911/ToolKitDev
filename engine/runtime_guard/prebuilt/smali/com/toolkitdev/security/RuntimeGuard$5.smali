.class Lcom/toolkitdev/security/RuntimeGuard$5;
.super Ljava/lang/Object;
.source "RuntimeGuard.java"

# interfaces
.implements Ljava/lang/Runnable;


# annotations
.annotation system Ldalvik/annotation/EnclosingMethod;
    value = Lcom/toolkitdev/security/RuntimeGuard;->scheduleTelemetryPush(Landroid/content/Context;Ljava/lang/String;)V
.end annotation

.annotation system Ldalvik/annotation/InnerClass;
    accessFlags = 0x0
    name = null
.end annotation


# instance fields
.field final synthetic val$ctx:Landroid/content/Context;

.field final synthetic val$eventType:Ljava/lang/String;


# direct methods
.method constructor <init>(Landroid/content/Context;Ljava/lang/String;)V
    .locals 0
    .annotation system Ldalvik/annotation/Signature;
        value = {
            "()V"
        }
    .end annotation

    .line 1181
    iput-object p1, p0, Lcom/toolkitdev/security/RuntimeGuard$5;->val$ctx:Landroid/content/Context;

    iput-object p2, p0, Lcom/toolkitdev/security/RuntimeGuard$5;->val$eventType:Ljava/lang/String;

    invoke-direct {p0}, Ljava/lang/Object;-><init>()V

    return-void
.end method


# virtual methods
.method public run()V
    .locals 4

    .line 1185
    :try_start_0
    iget-object v0, p0, Lcom/toolkitdev/security/RuntimeGuard$5;->val$ctx:Landroid/content/Context;

    iget-object v1, p0, Lcom/toolkitdev/security/RuntimeGuard$5;->val$eventType:Ljava/lang/String;

    invoke-static {v0, v1}, Lcom/toolkitdev/security/RuntimeGuard;->getPerfSnapshotJson(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;

    move-result-object v0

    .line 1186
    const-string v1, "ToolKitDevPerf"

    invoke-static {v1, v0}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I

    .line 1187
    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$1000()Ljava/lang/String;

    move-result-object v1

    if-eqz v1, :cond_3

    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$1000()Ljava/lang/String;

    move-result-object v1

    invoke-virtual {v1}, Ljava/lang/String;->length()I

    move-result v1
    :try_end_0
    .catchall {:try_start_0 .. :try_end_0} :catchall_2

    const/16 v2, 0x8

    if-ge v1, v2, :cond_0

    goto :goto_1

    .line 1188
    :cond_0
    nop

    .line 1190
    const/4 v1, 0x0

    :try_start_1
    new-instance v2, Ljava/net/URL;

    invoke-static {}, Lcom/toolkitdev/security/RuntimeGuard;->access$1000()Ljava/lang/String;

    move-result-object v3

    invoke-direct {v2, v3}, Ljava/net/URL;-><init>(Ljava/lang/String;)V

    invoke-virtual {v2}, Ljava/net/URL;->openConnection()Ljava/net/URLConnection;

    move-result-object v2

    check-cast v2, Ljava/net/HttpURLConnection;
    :try_end_1
    .catchall {:try_start_1 .. :try_end_1} :catchall_1

    .line 1191
    :try_start_2
    const-string v1, "POST"

    invoke-virtual {v2, v1}, Ljava/net/HttpURLConnection;->setRequestMethod(Ljava/lang/String;)V

    .line 1192
    const/16 v1, 0x7d0

    invoke-virtual {v2, v1}, Ljava/net/HttpURLConnection;->setConnectTimeout(I)V

    .line 1193
    invoke-virtual {v2, v1}, Ljava/net/HttpURLConnection;->setReadTimeout(I)V

    .line 1194
    const/4 v1, 0x1

    invoke-virtual {v2, v1}, Ljava/net/HttpURLConnection;->setDoOutput(Z)V

    .line 1195
    const-string v1, "Content-Type"

    const-string v3, "application/json; charset=UTF-8"

    invoke-virtual {v2, v1, v3}, Ljava/net/HttpURLConnection;->setRequestProperty(Ljava/lang/String;Ljava/lang/String;)V

    .line 1196
    const-string v1, "UTF-8"

    invoke-virtual {v0, v1}, Ljava/lang/String;->getBytes(Ljava/lang/String;)[B

    move-result-object v0

    .line 1197
    invoke-virtual {v2}, Ljava/net/HttpURLConnection;->getOutputStream()Ljava/io/OutputStream;

    move-result-object v1

    .line 1198
    invoke-virtual {v1, v0}, Ljava/io/OutputStream;->write([B)V

    .line 1199
    invoke-virtual {v1}, Ljava/io/OutputStream;->flush()V

    .line 1200
    invoke-virtual {v1}, Ljava/io/OutputStream;->close()V

    .line 1201
    invoke-virtual {v2}, Ljava/net/HttpURLConnection;->getResponseCode()I
    :try_end_2
    .catchall {:try_start_2 .. :try_end_2} :catchall_0

    .line 1203
    if-eqz v2, :cond_1

    :try_start_3
    invoke-virtual {v2}, Ljava/net/HttpURLConnection;->disconnect()V

    .line 1207
    :cond_1
    goto :goto_2

    .line 1203
    :catchall_0
    move-exception v0

    move-object v1, v2

    goto :goto_0

    :catchall_1
    move-exception v0

    :goto_0
    if-eqz v1, :cond_2

    invoke-virtual {v1}, Ljava/net/HttpURLConnection;->disconnect()V

    .line 1204
    :cond_2
    throw v0
    :try_end_3
    .catchall {:try_start_3 .. :try_end_3} :catchall_2

    .line 1187
    :cond_3
    :goto_1
    return-void

    .line 1205
    :catchall_2
    move-exception v0

    .line 1208
    :goto_2
    return-void
.end method
