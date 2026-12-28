package com.anika.vpn.subscription

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

enum class RowKind { FULL_JSON, LINK }

/** One server row of a subscription. [config] = the row's full Xray JSON, or the share link as is. */
data class ParsedRow(
    val name: String,
    val isAuto: Boolean,
    val kind: RowKind,
    val protocol: String,
    val config: String,
)

data class ParsedBody(
    val rows: List<ParsedRow>,
    val meta: SubscriptionMeta,
    /** Lines that looked like links of a protocol we do not support, or broken JSON rows. */
    val skipped: Int,
    val format: String,
)

class SubscriptionParseException(message: String) : Exception(message)

/**
 * Body formats (the common set of Xray clients):
 * 1) Xray JSON: array of full configs (or one object) with "outbounds"; name = remarks; balancer rows = Auto.
 * 2) Share links: plain or base64 (optional "base64:" prefix); `#key: value` lines carry the same meta as headers.
 * gzip bodies are not supported yet (the service does not send them).
 */
object BodyParser {
    val SUPPORTED = setOf("vless", "vmess", "trojan", "ss", "hysteria2", "hy2")
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    fun parse(body: String): ParsedBody {
        var text = body.trim().removePrefix("﻿")
        if (text.isEmpty()) throw SubscriptionParseException("empty body")
        if (text.startsWith("[") || text.startsWith("{")) return parseJson(text)
        var format = "links"
        if (text.startsWith("base64:", ignoreCase = true)) text = text.substring(7).trim()
        if (!text.contains("://")) {
            text = decodeBase64(text) ?: throw SubscriptionParseException("unknown body format")
            format = "base64 links"
            if (text.trimStart().startsWith("[") || text.trimStart().startsWith("{")) return parseJson(text.trim())
        }
        return parseLinks(text, format)
    }

    private fun parseJson(text: String): ParsedBody {
        val root = runCatching { json.parseToJsonElement(text) }.getOrElse { throw SubscriptionParseException("bad JSON") }
        val items: List<JsonElement> = when (root) {
            is JsonArray -> root
            is JsonObject -> listOf(root)
            else -> throw SubscriptionParseException("bad JSON")
        }
        var skipped = 0
        val rows = items.mapIndexedNotNull { i, el ->
            val o = el as? JsonObject
            val outbounds = o?.get("outbounds") as? JsonArray
            if (o == null || outbounds == null) { skipped++; return@mapIndexedNotNull null }
            val balancers = (o["routing"] as? JsonObject)?.get("balancers") as? JsonArray
            val name = (o["remarks"] as? JsonPrimitive)?.contentOrNull?.trim()?.ifEmpty { null }
                ?: ((o["meta"] as? JsonObject)?.get("serverDescription") as? JsonPrimitive)?.contentOrNull
                ?: "Server ${i + 1}"
            val firstProxy = outbounds.firstOrNull { ob ->
                val p = (ob.jsonObject["protocol"] as? JsonPrimitive)?.contentOrNull
                p != null && p !in setOf("freedom", "blackhole", "dns")
            }
            val protocol = (firstProxy?.jsonObject?.get("protocol") as? JsonPrimitive)?.contentOrNull ?: "unknown"
            ParsedRow(name, isAuto = !balancers.isNullOrEmpty(), RowKind.FULL_JSON, protocol, o.toString())
        }
        if (rows.isEmpty()) throw SubscriptionParseException("no servers in JSON")
        return ParsedBody(rows, SubscriptionMeta(), skipped, "xray json")
    }

    private fun parseLinks(text: String, format: String): ParsedBody {
        val meta = mutableMapOf<String, String>()
        val rows = mutableListOf<ParsedRow>()
        var skipped = 0
        for (raw in text.lines()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("#")) {
                val i = line.indexOf(':')
                if (i > 1) meta[line.substring(1, i).trim().lowercase()] = line.substring(i + 1).trim()
                continue
            }
            val sep = line.indexOf("://")
            if (sep <= 0) { skipped++; continue }
            val scheme = line.substring(0, sep).lowercase()
            if (scheme !in SUPPORTED) { skipped++; continue }
            val protocol = if (scheme == "hy2") "hysteria2" else scheme
            val name = linkName(scheme, line) ?: "Server ${rows.size + 1}"
            rows += ParsedRow(name, isAuto = false, RowKind.LINK, protocol, line)
        }
        if (rows.isEmpty()) throw SubscriptionParseException("no supported servers")
        return ParsedBody(rows, HeaderParser.parse(meta), skipped, format)
    }

    private fun linkName(scheme: String, line: String): String? {
        if (scheme == "vmess") {
            val payload = line.substringAfter("://").substringBefore('#')
            val decoded = decodeBase64(payload) ?: return null
            return runCatching { (json.parseToJsonElement(decoded).jsonObject["ps"] as? JsonPrimitive)?.contentOrNull }
                .getOrNull()?.trim()?.ifEmpty { null }
        }
        val frag = line.substringAfter('#', "")
        return percentDecode(frag).trim().ifEmpty { null }
    }

    @OptIn(ExperimentalEncodingApi::class)
    fun decodeBase64(s: String): String? {
        val clean = s.filterNot { it.isWhitespace() }
        if (clean.isEmpty() || clean.any { !(it.isLetterOrDigit() || it in "+/=-_") }) return null
        val padded = clean.trimEnd('=').let { it + "=".repeat((4 - it.length % 4) % 4) }
        return runCatching { Base64.decode(padded.replace('-', '+').replace('_', '/')).decodeToString() }.getOrNull()
    }

    /** %XX decoding to UTF-8 ("+" stays "+": share-link fragments use %20). */
    fun percentDecode(s: String): String {
        if ('%' !in s) return s
        val out = ArrayList<Byte>(s.length)
        var i = 0
        while (i < s.length) {
            val c = s[i]
            if (c == '%' && i + 2 < s.length) {
                val v = s.substring(i + 1, i + 3).toIntOrNull(16)
                if (v != null) { out += v.toByte(); i += 3; continue }
            }
            c.toString().encodeToByteArray().forEach { out += it }
            i++
        }
        return out.toByteArray().decodeToString()
    }
}
