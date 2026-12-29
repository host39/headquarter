# Rust exports the JNI function with this binary class and method name.
-keep class com.host39.headquarter.Native {
    public static native byte[] call(byte[]);
}
