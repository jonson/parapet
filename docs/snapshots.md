# Snapshots and metrics

**Snapshot** in **Live** saves a JPEG from the selected stream. The browser uses your dashboard session. Other apps can use a read-only token from **Settings → API token & metrics**.

| Path | Response |
| --- | --- |
| `/ch0.jpg` | Main stream JPEG |
| `/ch1.jpg` | Substream JPEG |
| `/status.json` | Camera status in JSON |
| `/metrics` | Prometheus metrics |

## Fetch a snapshot

For a camera named `camera`, with the API token in the `PARAPET_TOKEN` environment variable, this request saves a single frame.

```sh
curl --fail --header "Authorization: Bearer $PARAPET_TOKEN" \
  http://camera.local/ch0.jpg --output snapshot.jpg
```

The token covers all four paths. Regenerating it invalidates the old token for every app that uses it. RTSP uses [separate credentials](configuration.md#authentication).
