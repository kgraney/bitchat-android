# UniFFI + JNA bindings for bitchat-core
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keep class com.bitchat.core.** { *; }
-dontwarn com.sun.jna.**
