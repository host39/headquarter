package com.host39.headquarter

import android.app.ActivityManager
import android.app.KeyguardManager
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.BatteryManager
import android.os.Build
import android.os.Environment
import android.os.StatFs
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject

/**
 * Reads the catalog fields through Android's APIs (ADR-013, "Collectors"), with install-time
 * permissions only. A field without a source on this phone is listed as unavailable; one that
 * cannot be read right now is left out, never guessed. The core sends only what both policies
 * allow, so reading a field here does not share it.
 */
internal class Fields(private val context: Context) {
    private val values = JSONObject()
    private val unavailable = JSONArray()

    fun snapshot(): JSONObject {
        read("device.hostname") {
            Settings.Global.getString(context.contentResolver, Settings.Global.DEVICE_NAME)
                ?.takeIf { it.isNotBlank() } ?: Build.MODEL
        }
        read("device.os") {
            "Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), patch ${Build.VERSION.SECURITY_PATCH}"
        }
        read("device.kernel") { System.getProperty("os.version") }
        read("device.model") {
            if (Build.MODEL.startsWith(Build.MANUFACTURER, ignoreCase = true)) {
                Build.MODEL
            } else {
                "${Build.MANUFACTURER} ${Build.MODEL}"
            }
        }
        read("device.uptime") { SystemClock.elapsedRealtime() / 1000.0 }
        read("device.lock") {
            if (context.getSystemService(KeyguardManager::class.java).isDeviceSecure) "Secured" else "Not Secured"
        }
        read("health.memory") {
            val memory = ActivityManager.MemoryInfo()
            context.getSystemService(ActivityManager::class.java).getMemoryInfo(memory)
            memory.totalMem.takeIf { it > 0 }?.let { 100.0 * (1 - memory.availMem.toDouble() / it) }
        }
        read("health.disk") {
            val data = StatFs(Environment.getDataDirectory().path)
            data.totalBytes.takeIf { it > 0 }?.let {
                JSONObject().put("data", 100.0 * (1 - data.availableBytes.toDouble() / it))
            }
        }
        battery()
        read("net.addresses") { addresses() }
        read("net.dns") { dns() }
        read("apps.host39") { apps() }
        return JSONObject().put("values", values).put("unavailable", unavailable)
    }

    private fun read(field: String, source: () -> Any?) {
        try {
            source()?.let { values.put(field, it) }
        } catch (error: RuntimeException) {
            Log.w(Agent.TAG, "agent.android.field.unreadable $field", error)
        }
    }

    /** Charge and the battery's temperature, from the sticky battery intent. */
    private fun battery() {
        val intent = context.registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED))
        if (intent?.getBooleanExtra(BatteryManager.EXTRA_PRESENT, true) == false) {
            unavailable.put("health.battery").put("health.temperature")
            return
        }
        read("health.battery") {
            context.getSystemService(BatteryManager::class.java)
                .getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
                .takeIf { it in 0..100 }
                ?.toDouble()
        }
        read("health.temperature") {
            intent?.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, Int.MIN_VALUE)
                ?.takeIf { it != Int.MIN_VALUE }
                ?.let { JSONObject().put("battery", it / 10.0) }
        }
    }

    /** Every address of every network, with the network's kind. */
    private fun addresses(): JSONArray {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val rows = JSONArray()
        @Suppress("DEPRECATION") // One reading per run; a callback would wait for every network.
        for (network in connectivity.allNetworks) {
            val link = connectivity.getLinkProperties(network) ?: continue
            val kind = kind(connectivity.getNetworkCapabilities(network))
            for (address in link.linkAddresses) {
                val host = address.address.hostAddress?.substringBefore('%') ?: continue
                rows.put(
                    JSONObject()
                        .put("interface", link.interfaceName ?: kind)
                        .put("address", "$host/${address.prefixLength}")
                        .put("kind", kind),
                )
            }
        }
        return rows
    }

    private fun kind(capabilities: NetworkCapabilities?): String =
        when {
            capabilities == null -> "other"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> "vpn"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "wifi"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "cellular"
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }

    /** The active network's DNS servers, and the Private DNS host name while it is in use. */
    private fun dns(): JSONArray? {
        val connectivity = context.getSystemService(ConnectivityManager::class.java)
        val link = connectivity.getLinkProperties(connectivity.activeNetwork) ?: return null
        val servers = JSONArray()
        link.dnsServers.mapNotNull { it.hostAddress?.substringBefore('%') }.forEach { servers.put(it) }
        if (link.isPrivateDnsActive) link.privateDnsServerName?.let { servers.put(it) }
        return servers
    }

    /** The versions of the host39 apps listed in the manifest's `<queries>`. */
    private fun apps(): JSONArray {
        val rows = JSONArray()
        for ((name, packageName) in HOST39_APPS) {
            val version =
                try {
                    context.packageManager.getPackageInfo(packageName, 0).versionName
                } catch (_: PackageManager.NameNotFoundException) {
                    null
                } ?: continue
            rows.put(JSONObject().put("name", name).put("version", version))
        }
        return rows
    }

    companion object {
        /** App names as the Linux packages report them, by Android package name. */
        private val HOST39_APPS =
            listOf(
                "taskies" to "app.taskies",
                "habits" to "app.habits",
                "milestones" to "app.milestones",
                "copilot" to "com.host39.copilot",
            )
    }
}
