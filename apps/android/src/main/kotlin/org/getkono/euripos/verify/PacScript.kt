package org.getkono.euripos.verify

import android.app.admin.DeviceAdminReceiver
import android.app.admin.DevicePolicyManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.ProxyInfo

/** Makes the app a device owner, which adb can do on a device with no accounts. */
class Owner : DeviceAdminReceiver()

/**
 * Sets the device's PAC script to the intent's data, or no proxy without any.
 * Android has no shell command for it; a device owner may.
 */
class SetPacScript : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        context.getSystemService(DevicePolicyManager::class.java).setRecommendedGlobalProxy(
            ComponentName(context, Owner::class.java),
            intent.data?.let(ProxyInfo::buildPacProxy),
        )
    }
}
