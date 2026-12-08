# Only the reflected application policy requires a stable name.
-keep class com.appshield.generated.ShieldIntegrityConfig { public static final java.lang.String JSON; }
-keep,allowobfuscation class com.appshield.runtime.ShieldStrings { public static java.lang.String decode*(...); }
-keep,allowobfuscation class com.appshield.runtime.ShieldStartup { public static void verifyHost(java.lang.Object); }
-keep class com.appshield.runtime.ShieldStartupProvider { public <init>(); }

# JNI name binding must survive R8.
-keep class com.appshield.runtime.ShieldVm { *; }
