package com.anika.vpn.subscription

import com.anika.vpn.AppInfo

/** Device data sent with the subscription request (no device language). */
interface DeviceInfo {
    /** "android" or "windows": the last part of our User-Agent. */
    val platform: String
    /** x-device-os: "Android" / "Windows". */
    val osName: String
    val osVersion: String
    val model: String
    val locale: String
    /** Stable per device and app: survives updates (the panel counts devices by it). */
    val hwid: String
    /** HomeCountry.of this device; null = not in its list or not known. This value is used on the device only. */
    val homeCountry: String? get() = null
    /** LocalRoute.here of this device: whose local services may go direct. This value is used on the device only. */
    val country: String? get() = null
    /** The network now; only for a server report the user agreed to (ServerReporter). */
    fun network(): com.anika.vpn.domain.NetContext = com.anika.vpn.domain.NetContext()
    /** A test build asked to run the server reports while they are off (Gradle app.reportsPreview); never a release. */
    val reportsPreview: Boolean get() = false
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
    )

    /** Names of the headers of [build] that describe the device: they go only to the host of the link itself. */
    val DEVICE = listOf("x-hwid", "x-device-os", "x-ver-os", "x-device-model", "x-app-version")

    /**
     * Headers of the request to our site (the limits): the site needs only the link in the body, so no device data
     * (no HWID, model, OS version or language), only the app name / version / platform of the User-Agent.
     */
    fun site(d: DeviceInfo): Map<String, String> = linkedMapOf(
        "User-Agent" to userAgent(d),
        "Accept" to "application/json",
    )
}

/**
 * The host a request to [url] really goes to, as the network library reads the link ("https://a.com@b.com/x" = "b.com";
 * other letters than Latin as "xn--..."); null = not a web link.
 */
expect fun hostOf(url: String): String?

/** Epoch milliseconds (platform clock). */
expect fun nowMs(): Long
