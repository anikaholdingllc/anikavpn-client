package com.anika.vpn.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import androidx.core.content.ContextCompat
import com.anika.vpn.data.AppPreferences
import com.anika.vpn.subscription.SubscriptionRepository
import com.anika.vpn.vpn.AutoStart
import com.anika.vpn.vpn.autoStart
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import org.koin.core.component.KoinComponent
import org.koin.core.component.inject

/**
 * Boot rule, runs in the UI process:
 * - phone start + setting "connect on device start": connect to the remembered server (the service waits for a
 *   network by itself);
 * - app update: all our processes were killed, so bring back the tunnel that was on.
 */
class BootReceiver : BroadcastReceiver(), KoinComponent {
    private val prefs: AppPreferences by inject()
    private val repo: SubscriptionRepository by inject()
    private val vpn: AndroidVpnController by inject()
    private val trial: com.anika.vpn.subscription.TrialKeeper by inject()
    private val allowance: com.anika.vpn.subscription.AllowanceKeeper by inject()

    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                if (!VpnIpc.activeThisBoot(ctx)) return
                // the tunnel was on before the update: when it cannot come back the user is told
                if (VpnService.prepare(ctx) != null) return Alerts.autoFailed(ctx, "app updated: VPN permission is gone")
                Log.i(TAG, "app updated: restoring the tunnel")
                try {
                    ContextCompat.startForegroundService(
                        ctx, Intent(ctx, AnikaVpnService::class.java).setAction(VpnIpc.ACTION_RESTORE),
                    )
                } catch (e: Throwable) {
                    Alerts.autoFailed(ctx, "app updated: start refused: ${e.message}")
                }
            }
            Intent.ACTION_BOOT_COMPLETED -> {
                val result = goAsync()
                CoroutineScope(Dispatchers.Default).launch {
                    try {
                        if (!prefs.autostart.first()) return@launch
                        val start = autoStart(repo, prefs, trial, allowance)
                        if (start is AutoStart.Hold && VpnService.prepare(ctx) == null) {
                            Log.i(TAG, "boot autostart: torrent server, no tunnel (${start.reason}): the internet stays closed")
                            return@launch vpn.hold(start.session, start.reason) // the service tells the user
                        }
                        val session = (start as? AutoStart.Go)?.session
                        val started = session != null && vpn.autostart(session)
                        Log.i(TAG, "boot autostart: server=${session?.serverName} started=$started")
                        // the setting is on and nothing started (no server, trial over, VPN permission gone); with
                        // nothing to connect with it is said once, not at every start of the phone (BootNotice)
                        val notes = ctx.getSharedPreferences(NOTES, Context.MODE_PRIVATE)
                        if (com.anika.vpn.vpn.BootNotice.tell(session != null, started, notes.getBoolean(TOLD, false))) {
                            Alerts.autoFailed(ctx, if (session == null) "boot: no session" else "boot: no VPN permission")
                        }
                        notes.edit().putBoolean(TOLD, com.anika.vpn.vpn.BootNotice.told(session != null)).apply()
                    } catch (e: Throwable) {
                        Log.e(TAG, "boot autostart: ${e.message}")
                        Alerts.autoFailed(ctx, "boot: ${e.message}")
                    } finally {
                        result.finish()
                    }
                }
            }
        }
    }

    private companion object {
        const val TAG = "AnikaVpn"
        const val NOTES = "boot_notice"
        const val TOLD = "no_session_told"
    }
}
