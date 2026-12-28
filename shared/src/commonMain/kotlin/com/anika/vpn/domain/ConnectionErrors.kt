package com.anika.vpn.domain

/** Known kinds of ConnectionState.Error; the UI shows a readable text per kind (UNKNOWN: general text + details). */
enum class ErrorKind { NO_NETWORK, NETWORK_BACK, OTHER_VPN, ADMIN_DENIED, SERVICE_DOWN, VPN_PERMISSION, STOPPED, BAD_SERVER, CORE_FILES, TRIAL_ENDED, LIMIT_ENDED, AUTO_START, UNKNOWN }

/** A button under an error text; the UI shows only those the platform and the subscription can do. */
enum class ErrorAction {
    /** Connect again. */
    RETRY,
    /** Simple mode: the next best place by itself; else the Servers tab. */
    OTHER_SERVER,
    /** The subscription's support link. */
    SUPPORT,
    /** The system page of the app (Android: allow what the phone blocks). */
    APP_SETTINGS,
    /** Windows: switch to the mode that needs no administrator rights and connect. */
    SYSTEM_PROXY,
}

object ConnectionErrors {
    /**
     * Android: the system started the VPN by itself (Always-on) with no saved session, and the app could not give
     * one in time (no server, no answer). Set by AnikaVpnService instead of the raw "no saved session".
     */
    const val AUTO_START_ERROR = "could not start by itself"

    /**
     * The device has no network at all. The VPN layers set this fixed text, never a translated one: [kind] must
     * know it in every language of the phone (the UI shows its own words for the kind).
     */
    const val NO_NETWORK_ERROR = "no network"

    /** As [NO_NETWORK_ERROR], and meanwhile there is a network again: only while the internet is kept closed ([onNetwork]). */
    const val NETWORK_BACK_ERROR = "the network is back"

    /**
     * The network came ([present]) or went while [state] keeps the internet closed: "no network" must not stay on the
     * screen when there is one. The state to show now, null = nothing to change. Nothing connects by itself.
     */
    fun onNetwork(state: ConnectionState, present: Boolean): ConnectionState? {
        if (state !is ConnectionState.Error || !state.held) return null
        val kind = kind(state.message)
        return when {
            present && kind == ErrorKind.NO_NETWORK -> ConnectionState.Error(NETWORK_BACK_ERROR, held = true)
            !present && kind == ErrorKind.NETWORK_BACK -> ConnectionState.Error(NO_NETWORK_ERROR, held = true)
            else -> null
        }
    }

    /** The chosen torrent server is gone from the subscription and no other is left (SimpleMode.lostTorrent). */
    const val SERVER_GONE_ERROR = "the chosen server is gone"

    /** The buttons that fit an error, in the order shown. [allClosed] = no row is left to go to (Allowance.allClosed). */
    fun actions(kind: ErrorKind, allClosed: Boolean = false): List<ErrorAction> = when (kind) {
        ErrorKind.NO_NETWORK, ErrorKind.NETWORK_BACK, ErrorKind.OTHER_VPN -> listOf(ErrorAction.RETRY)
        ErrorKind.ADMIN_DENIED -> listOf(ErrorAction.RETRY, ErrorAction.SYSTEM_PROXY)
        ErrorKind.SERVICE_DOWN -> listOf(ErrorAction.RETRY, ErrorAction.SYSTEM_PROXY)
        ErrorKind.VPN_PERMISSION -> listOf(ErrorAction.RETRY, ErrorAction.APP_SETTINGS)
        ErrorKind.STOPPED -> listOf(ErrorAction.RETRY, ErrorAction.OTHER_SERVER)
        ErrorKind.BAD_SERVER -> listOf(ErrorAction.OTHER_SERVER, ErrorAction.SUPPORT)
        ErrorKind.CORE_FILES -> listOf(ErrorAction.SUPPORT)
        ErrorKind.TRIAL_ENDED -> emptyList() // the trial card and its screen offer the way out
        // the server's traffic allowance is used up and the VPN layer found no other row: the user picks one
        ErrorKind.LIMIT_ENDED -> if (allClosed) emptyList() else listOf(ErrorAction.OTHER_SERVER)
        ErrorKind.AUTO_START -> listOf(ErrorAction.RETRY)
        ErrorKind.UNKNOWN -> listOf(ErrorAction.RETRY, ErrorAction.OTHER_SERVER, ErrorAction.SUPPORT)
    }

    /** The server (not the device or the network) is the likely cause: simple mode tries another place once. */
    fun serverSide(kind: ErrorKind): Boolean = kind == ErrorKind.BAD_SERVER || kind == ErrorKind.UNKNOWN

    /** Matches the raw texts the VPN layers set (DesktopVpnController, AndroidVpnController, AnikaVpnService, GuardService). */
    fun kind(message: String): ErrorKind {
        val m = message.lowercase()
        return when {
            Trial.ENDED_ERROR in m -> ErrorKind.TRIAL_ENDED
            Allowance.ENDED_ERROR in m -> ErrorKind.LIMIT_ENDED
            NETWORK_BACK_ERROR in m -> ErrorKind.NETWORK_BACK
            AUTO_START_ERROR in m -> ErrorKind.AUTO_START
            // the Russian text: a state kept from a build that still set the phone's words
            NO_NETWORK_ERROR in m || "нет подключения к сети" in m -> ErrorKind.NO_NETWORK
            "another vpn" in m -> ErrorKind.OTHER_VPN
            "tunnel service does not answer" in m -> ErrorKind.SERVICE_DOWN
            "administrator rights" in m -> ErrorKind.ADMIN_DENIED
            "vpn permission" in m -> ErrorKind.VPN_PERMISSION
            "stopped unexpectedly" in m -> ErrorKind.STOPPED
            "row is not an xray json" in m || "row has no outbounds" in m || "duplicate outbound tag" in m -> ErrorKind.BAD_SERVER
            SERVER_GONE_ERROR in m -> ErrorKind.BAD_SERVER
            "core files not found" in m || "cannot unpack" in m -> ErrorKind.CORE_FILES
            else -> ErrorKind.UNKNOWN
        }
    }
}
