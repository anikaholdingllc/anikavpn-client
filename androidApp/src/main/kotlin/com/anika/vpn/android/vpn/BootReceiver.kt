package com.anika.vpn.android.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.util.Log
import androidx.core.content.ContextCompat
import com.anika.vpn.data.AppPreferences
import com.anika.vpn.subscription.SubscriptionRepository
import com.anika.vpn.vpn.autoSession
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

    override fun onReceive(ctx: Context, intent: Intent) {
        when (intent.action) {
            Intent.ACTION_MY_PACKAGE_REPLACED -> {
                if (!VpnIpc.activeThisBoot(ctx) || VpnService.prepare(ctx) != null) return
                Log.i(TAG, "app updated: restoring the tunnel")
                ContextCompat.startForegroundService(
                    ctx, Intent(ctx, AnikaVpnService::class.java).setAction(VpnIpc.ACTION_RESTORE),
                )
            }
            Intent.ACTION_BOOT_COMPLETED -> {
                val result = goAsync()
                CoroutineScope(Dispatchers.Default).launch {
                    try {
                        if (!prefs.autostart.first()) return@launch
                        val session = autoSession(repo, prefs, trial)
                        val started = session != null && vpn.autostart(session)
                        Log.i(TAG, "boot autostart: server=${session?.serverName} started=$started")
                    } catch (e: Throwable) {
                        Log.e(TAG, "boot autostart: ${e.message}")
                    } finally {
                        result.finish()
                    }
                }
            }
        }
    }

    private companion object {
        const val TAG = "AnikaVpn"
    }
}
