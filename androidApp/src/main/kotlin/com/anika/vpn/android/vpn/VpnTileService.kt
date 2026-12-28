package com.anika.vpn.android.vpn

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import com.anika.vpn.android.MainActivity
import com.anika.vpn.android.R
import com.anika.vpn.data.AppPreferences
import com.anika.vpn.domain.ConnectionState
import com.anika.vpn.subscription.SubscriptionRepository
import com.anika.vpn.domain.canTurnOff
import com.anika.vpn.domain.keepsClosed
import com.anika.vpn.vpn.AutoStart
import com.anika.vpn.vpn.autoStart
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import org.koin.core.component.KoinComponent
import org.koin.core.component.inject

/**
 * Quick settings tile (main process, active + toggleable, shows server and state). A tap connects to the
 * remembered server or disconnects. Active tile: the system asks for the state only when we call [refresh].
 */
class VpnTileService : TileService(), KoinComponent {
    private val vpn: AndroidVpnController by inject()
    private val prefs: AppPreferences by inject()
    private val repo: SubscriptionRepository by inject()
    private val trial: com.anika.vpn.subscription.TrialKeeper by inject()
    private val allowance: com.anika.vpn.subscription.AllowanceKeeper by inject()
    private var listening: CoroutineScope? = null

    override fun onStartListening() {
        listening?.cancel()
        listening = MainScope().also { s -> s.launch { vpn.state.collect(::show) } }
    }

    override fun onStopListening() {
        listening?.cancel()
        listening = null
    }

    override fun onClick() {
        // switching the VPN off from a locked screen needs the unlock; switching it on does not
        if (isLocked && qsTile?.state == Tile.STATE_ACTIVE) unlockAndRun(::toggle) else toggle()
    }

    private fun toggle() {
        work.launch {
            try {
                // No active mark = the tunnel is off for sure: connect at once. Otherwise ask the service (the UI
                // process may have just been started for this tap, its own state is only a default).
                val state = if (VpnIpc.activeThisBoot(this@VpnTileService)) vpn.freshState() else ConnectionState.Disconnected
                when {
                    state.canTurnOff -> vpn.disconnect()
                    state == ConnectionState.Disconnecting -> {}
                    else -> {
                        val start = autoStart(repo, prefs, trial, allowance)
                        if (start is AutoStart.Hold) vpn.hold(start.session, start.reason) // and the window says why
                        val session = (start as? AutoStart.Go)?.session
                        val started = session != null && vpn.connectQuietly(session)
                        Log.i(TAG, "tile: connect server=${session?.serverName} started=$started")
                        if (!started) openApp() // no subscription yet, or the VPN permission must be asked in a window
                    }
                }
            } catch (e: Throwable) {
                Log.e(TAG, "tile: ${e.message}")
            }
        }
    }

    private fun show(s: ConnectionState) {
        val tile = qsTile ?: return
        tile.state = if (s.canTurnOff) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.app_name)
        if (Build.VERSION.SDK_INT >= 29) {
            tile.subtitle = when (s) {
                is ConnectionState.Connected -> placeOrName(s.serverName)
                ConnectionState.Connecting -> getString(R.string.vpn_connecting)
                else -> getString(if (s.keepsClosed) R.string.vpn_held_title else R.string.vpn_off)
            }
        }
        tile.updateTile()
    }

    // Android 14+ throws on startActivityAndCollapse(Intent), so it runs only below 14 (SDK_INT check);
    // lint does not see the check, hence the suppress.
    @SuppressLint("StartActivityAndCollapseDeprecated")
    @Suppress("DEPRECATION")
    private fun openApp() {
        val i = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 2, i, PendingIntent.FLAG_IMMUTABLE))
        } else {
            startActivityAndCollapse(i)
        }
    }

    companion object {
        private const val TAG = "AnikaVpn"

        /** Outlives one bind of the tile: a tap's work must finish after the system unbinds us. */
        private val work = MainScope()

        /** State changed: ask the system to bind the tile so it shows the new state (any of our processes). */
        fun refresh(c: Context) {
            try {
                requestListeningState(c, ComponentName(c, VpnTileService::class.java))
            } catch (e: Throwable) {
                Log.e(TAG, "tile refresh: ${e.message}")
            }
        }
    }
}
