package com.anika.vpn.domain

/** Known kinds of ConnectionState.Error; the UI shows a readable text per kind (UNKNOWN: general text + details). */
enum class ErrorKind { NO_NETWORK, OTHER_VPN, ADMIN_DENIED, VPN_PERMISSION, STOPPED, BAD_SERVER, CORE_FILES, TRIAL_ENDED, UNKNOWN }

object ConnectionErrors {
    /** Matches the raw texts the VPN layers set (DesktopVpnController, AndroidVpnController, AnikaVpnService, GuardService). */
    fun kind(message: String): ErrorKind {
        val m = message.lowercase()
        return when {
            Trial.ENDED_ERROR in m -> ErrorKind.TRIAL_ENDED
            "no network" in m || "нет подключения к сети" in m -> ErrorKind.NO_NETWORK
            "another vpn" in m -> ErrorKind.OTHER_VPN
            "administrator rights" in m -> ErrorKind.ADMIN_DENIED
            "vpn permission" in m -> ErrorKind.VPN_PERMISSION
            "stopped unexpectedly" in m -> ErrorKind.STOPPED
            "row is not an xray json" in m || "row has no outbounds" in m || "duplicate outbound tag" in m -> ErrorKind.BAD_SERVER
            "core files not found" in m || "cannot unpack" in m -> ErrorKind.CORE_FILES
            else -> ErrorKind.UNKNOWN
        }
    }
}
