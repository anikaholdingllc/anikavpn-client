package com.anika.vpn.subscription

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/** Subscription headers (same names as `#key:` body lines). Keys are matched case-insensitively. */
object HeaderParser {
    fun parse(headers: Map<String, String>): SubscriptionMeta {
        val h = headers.mapKeys { it.key.trim().lowercase() }
        val info = h["subscription-userinfo"]?.let(::parseUserInfo).orEmpty()
        return SubscriptionMeta(
            title = h["profile-title"]?.let(::decodeValue)?.ifBlank { null },
            upload = info["upload"],
            download = info["download"],
            total = info["total"],
            expire = info["expire"],
            updateIntervalHours = h["profile-update-interval"]?.trim()?.toIntOrNull()?.takeIf { it > 0 },
            supportUrl = h["support-url"]?.trim()?.takeIf(::isWebUrl),
            webPageUrl = h["profile-web-page-url"]?.trim()?.takeIf(::isWebUrl),
            announce = h["announce"]?.let(::decodeValue)?.ifBlank { null },
            announceUrl = h["announce-url"]?.trim()?.takeIf(::isWebUrl),
        )
    }

    /** "upload=0; download=40124350; total=0; expire=1795541497" */
    fun parseUserInfo(v: String): Map<String, Long> = v.split(';').mapNotNull { part ->
        val i = part.indexOf('=')
        if (i <= 0) null else part.substring(0, i).trim().lowercase() to (part.substring(i + 1).trim().toLongOrNull() ?: return@mapNotNull null)
    }.toMap()

    /** Values may be plain or "base64:<utf-8 text in base64>". */
    @OptIn(ExperimentalEncodingApi::class)
    fun decodeValue(v: String): String {
        val t = v.trim()
        if (!t.startsWith("base64:", ignoreCase = true)) return t
        val payload = t.substring(7).trim()
        return runCatching { Base64.decode(payload).decodeToString() }
            .recoverCatching { Base64.UrlSafe.decode(payload).decodeToString() }
            .getOrDefault(t).trim()
    }

    /** The links the app opens for the user: https and Telegram only. */
    fun isWebUrl(s: String) = s.startsWith("https://", true) || s.startsWith("tg://", true)
}
