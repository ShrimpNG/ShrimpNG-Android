# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

-keepattributes Signature,InnerClasses,EnclosingMethod,*Annotation*

# ryNet JNI and callbacks
-keep class dev.yzewe.rynet.core.** { *; }
-keep @androidx.annotation.Keep class * { *; }
-keepclassmembers class * {
    @androidx.annotation.Keep *;
}
-keepclassmembers class com.v2ray.ang.service.CoreVpnService {
    public boolean protect(int);
}

# hev-socks5-tunnel JNI
-keepclassmembers class com.v2ray.ang.service.TProxyService$Companion {
    native <methods>;
}

# Xray gomobile bridge
-keep class go.** { *; }
-keep class libv2ray.** { *; }

# Gson models & enums (serialized/deserialized via reflection)
-keep class com.v2ray.ang.dto.** { *; }
-keep class com.v2ray.ang.enums.** { *; }
-keep class com.v2ray.ang.handler.SessionLogStore$Session { *; }
-keep class com.v2ray.ang.widget.WidgetProfileRef { *; }
-keepclassmembers class * {
    @com.google.gson.annotations.SerializedName <fields>;
}

# Custom Views, Preferences, and Fragments referenced in XML
-keep class com.v2ray.ang.ui.widget.** {
    public <init>(...);
}
-keep class com.v2ray.ang.ui.SettingsActivity$** { *; }
-keep class androidx.emoji2.text.AppleEmojiSpan { *; }

# WorkManager workers
-keep public class * extends androidx.work.ListenableWorker {
    public <init>(android.content.Context, androidx.work.WorkerParameters);
}
