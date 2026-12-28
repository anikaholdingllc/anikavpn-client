package com.anika.vpn.subscription

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.security.MessageDigest
import java.util.concurrent.TimeUnit

actual fun hostOf(url: String): String? = url.trim().toHttpUrlOrNull()?.host

actual fun nowMs(): Long = System.currentTimeMillis()

/** OkHttp GET. Body limit 5 MB (a full-config subscription is about 65 KB). */
class OkHttpSubscriptionFetcher(
    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(20, TimeUnit.SECONDS)
        .callTimeout(40, TimeUnit.SECONDS)
        .followRedirects(true)
        .followSslRedirects(false) // an https link is never sent on to an http:// address
        .addNetworkInterceptor { chain -> // runs for every step of a redirect
            val req = chain.request()
            if (req.url.host == chain.call().request().url.host) chain.proceed(req)
            else chain.proceed(req.newBuilder().apply { RequestHeaders.DEVICE.forEach(::removeHeader) }.build())
        }
        .build(),
) : SubscriptionFetcher {
    override suspend fun fetch(url: String, headers: Map<String, String>): FetchResult = withContext(Dispatchers.IO) {
        execute(Request.Builder().url(url).get().apply { headers.forEach { (k, v) -> header(k, v) } }.build())
    }

    override suspend fun postJson(url: String, headers: Map<String, String>, json: String): FetchResult =
        withContext(Dispatchers.IO) {
            val body = json.toRequestBody("application/json; charset=utf-8".toMediaType())
            execute(Request.Builder().url(url).post(body).apply { headers.forEach { (k, v) -> header(k, v) } }.build())
        }

    override suspend fun delete(url: String, headers: Map<String, String>, json: String?): FetchResult =
        withContext(Dispatchers.IO) {
            val body = json?.toRequestBody("application/json; charset=utf-8".toMediaType())
            execute(Request.Builder().url(url).delete(body).apply { headers.forEach { (k, v) -> header(k, v) } }.build())
        }

    private fun execute(req: Request): FetchResult {
        return client.newCall(req).execute().use { res ->
            val body = res.body?.let { b ->
                val src = b.source()
                src.request(MAX_BODY + 1)
                if (src.buffer.size > MAX_BODY) throw SubscriptionParseException("body too large")
                src.buffer.readUtf8()
            }.orEmpty()
            val map = res.headers.toMultimap().mapValues { it.value.joinToString(", ") }
            FetchResult(res.code, map, body)
        }
    }

    private companion object {
        const val MAX_BODY = 5L * 1024 * 1024
    }
}

/** SHA-256 hex, first 32 chars. Salted with the app id so other apps cannot match our HWID. */
fun hwidOf(appId: String, raw: String): String {
    val d = MessageDigest.getInstance("SHA-256").digest("$appId:$raw".toByteArray())
    return d.joinToString("") { "%02x".format(it) }.take(32)
}
