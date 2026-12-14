# RTSP streams

Parapet serves two H.264 streams over the local network. Both default to 15 fps without audio.

| Stream | Path | Resolution | Default bitrate |
| --- | --- | --- | --- |
| Main | `/ch0` | 2304 × 1296 | 1,200 kbit/s |
| Sub | `/ch1` | 640 × 360 | 500 kbit/s |

Change the bitrate and [rate control mode](encoding.md#rate-control) in **Streams → Edit encoding**.

## Stream addresses

In **Streams**, select **Copy** beside **RTSP video** for the full address, including the stream login. Use **TCP** for transport.

For clients with separate login fields, use the address without credentials. These examples assume the camera is named `camera`.

```text
rtsp://camera.local/ch0
rtsp://camera.local/ch1
```

If your client can’t resolve `.local` names, replace `camera.local` with the camera’s IP address.

## Authentication

RTSP uses Digest authentication. Change the stream login under **Settings → RTSP credentials**, then update each client. The dashboard password stays the same.

Stream usernames accept 1–32 letters, digits, dots, underscores or hyphens. The name `root` is reserved. Stream passwords accept 1–63 printable ASCII characters.

Keep HTTP and RTSP on a private network. Both protocols are unencrypted.

[RTSP troubleshooting](recovery.md#rtsp-connection)
