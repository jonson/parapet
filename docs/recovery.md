# Troubleshooting

## Wi-Fi and sign-in

After **Save & Connect**, rejoin your home Wi-Fi. If the camera’s `.local` address won’t open, use its IP address from your router’s device list. Sign in with the camera password.

If the camera can’t join Wi-Fi, the setup network returns within about two minutes. Rejoin it to see the error. Check the password and use a 2.4 GHz WPA2-Personal network.

## RTSP connection

If **Live** works but your RTSP client can’t connect, [copy the RTSP address](configuration.md#rtsp-streams) again and select TCP. If logins fail after an upgrade, save new [RTSP credentials](configuration.md#authentication) and update each client.

Check **Status → Stream viewers**. A rising **Rejected logins** count points to stale credentials. Idle connections and clients awaiting login count toward the eight-connection limit.

## Backups and restoration

**Factory reset** erases your settings and leaves Parapet installed. To switch networks without losing your settings, use [Change network](network.md).

To remove Parapet from a Defender GO 2K, see [Restore stock firmware](devices/defender-go-2k-restore.md). You’ll need the original backup from the same camera. Keep backups private. They can contain Wi-Fi passwords.

## Failed updates

Keep power connected. Allow three minutes for the camera to restart, then check **Settings → Firmware → Installed version**.

If the previous version is still installed, the camera may have [rolled back](firmware.md#automatic-rollback). Check that the update matches your model and installed version before retrying. If the camera stays offline, see [advanced recovery](advanced-recovery.md#failed-application-trial).
