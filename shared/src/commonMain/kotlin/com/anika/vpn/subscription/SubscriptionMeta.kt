package com.anika.vpn.subscription

/** What the provider tells about a subscription (response headers or `#key:` body lines). */
data class SubscriptionMeta(
    val title: String? = null,
    val upload: Long? = null,
    val download: Long? = null,
    /** 0 = unlimited (some panels send 0). */
    val total: Long? = null,
    /** Epoch seconds, 0 = never. */
    val expire: Long? = null,
    val updateIntervalHours: Int? = null,
    val supportUrl: String? = null,
    val webPageUrl: String? = null,
    val announce: String? = null,
    val announceUrl: String? = null,
) {
    /** Fields of [this] win; empty ones are taken from [other]. */
    fun orElse(other: SubscriptionMeta) = SubscriptionMeta(
        title = title ?: other.title,
        upload = upload ?: other.upload,
        download = download ?: other.download,
        total = total ?: other.total,
        expire = expire ?: other.expire,
        updateIntervalHours = updateIntervalHours ?: other.updateIntervalHours,
        supportUrl = supportUrl ?: other.supportUrl,
        webPageUrl = webPageUrl ?: other.webPageUrl,
        announce = announce ?: other.announce,
        announceUrl = announceUrl ?: other.announceUrl,
    )
}

object UpdatePolicy {
    /** Default: every 120 min. A provider interval (profile-update-interval, hours) wins. */
    const val DEFAULT_MIN = 120
    /** A failed refresh is retried no sooner than this. */
    const val RETRY_MIN = 15

    fun intervalMin(providerIntervalMin: Long?): Long =
        providerIntervalMin?.takeIf { it > 0 } ?: DEFAULT_MIN.toLong()

    fun isDue(updatedAtMs: Long, lastAttemptAtMs: Long, providerIntervalMin: Long?, nowMs: Long): Boolean {
        val dueByAge = nowMs - updatedAtMs >= intervalMin(providerIntervalMin) * 60_000
        val retryOk = nowMs - lastAttemptAtMs >= RETRY_MIN * 60_000L
        return dueByAge && retryOk
    }
}
