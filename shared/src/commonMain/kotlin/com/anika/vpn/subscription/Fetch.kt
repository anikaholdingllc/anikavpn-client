package com.anika.vpn.subscription

import com.anika.vpn.AppInfo

/** Device data sent with the subscription request (the header set of Remnawave-style panels). */
interface DeviceInfo {
    /** "android" or "windows": the last part of our User-Agent. */
    val platform: String
    /** x-device-os: "Android" / "Windows". */
    val osName: String
    val osVersion: String
    val model: String
    val locale: String
    /** Stable per device and app: survives updates (Remnawave counts devices by it). */
    val hwid: String
    /** For people (Settings, About): "Android 13", "Windows 11 (build 26300)". */
    val osLabel: String get() = "$osName $osVersion"
}

class FetchResult(val code: Int, val headers: Map<String, String>, val body: String)

fun interface SubscriptionFetcher {
    suspend fun fetch(url: String, headers: Map<String, String>): FetchResult

    /** POST of a JSON body (the site's limits). Fetchers without it: the limits are never asked. */
    suspend fun postJson(url: String, headers: Map<String, String>, json: String): FetchResult =
        throw UnsupportedOperationException("no POST")

    /** DELETE, with a JSON body or none (the site's app account API). */
    suspend fun delete(url: String, headers: Map<String, String>, json: String? = null): FetchResult =
        throw UnsupportedOperationException("no DELETE")
}

object RequestHeaders {
    fun userAgent(d: DeviceInfo) = "${AppInfo.NAME}/${AppInfo.VERSION}/${d.platform}"

    fun build(d: DeviceInfo): Map<String, String> = linkedMapOf(
        "User-Agent" to userAgent(d),
        "Accept" to "*/*",
        "x-hwid" to d.hwid,
        "x-device-os" to d.osName,
        "x-ver-os" to d.osVersion,
        "x-device-model" to d.model,
        "x-app-version" to AppInfo.VERSION,
        "x-device-locale" to d.locale,
    )
}

/** Epoch milliseconds (platform clock). */
expect fun nowMs(): Long
