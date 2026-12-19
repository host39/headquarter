package com.host39.headquarter

/** The agent core in `libheadquarter.so` (`apps/agent-android/src`): one JSON request, one JSON answer. */
internal object Native {
    init {
        System.loadLibrary("headquarter")
    }

    @JvmStatic
    external fun call(request: ByteArray): ByteArray
}
