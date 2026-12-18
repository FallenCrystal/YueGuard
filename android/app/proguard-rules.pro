# ProGuard / R8 rules for YueGuard Native Android App
-keepattributes *Annotation*, InnerClasses
-dontnote org.bouncycastle.**
-keepclassmembers class com.yueguard.android.net.** { *; }
-keepclassmembers class com.yueguard.android.engine.** { *; }
