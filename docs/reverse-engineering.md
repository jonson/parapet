# How the Defender GO 2K media headers were derived

The camera’s factory application configures the image signal processor (ISP), sensor and video encoder through several drivers. Parapet uses those same driver interfaces on the [supported board](devices/defender-go-2k-hardware.md). Six C headers record the settings that the [media programs](architecture.md) use.

The starting point was a set of observations on a working camera. We recorded driver requests and their data, sensor bus transactions and writes to ISP registers. We compared multiple starts, light levels and frames to separate startup actions from recurring changes. We also consulted the driver binaries to check field layouts and the number of bytes the drivers actually read. A captured value alone does not explain what every field means.

## From measurements to headers

| Header | Contents |
| --- | --- |
| [replay_plan.h](../boards/defender-go-2k/media/replay_plan.h) | Driver operations in startup order through the first frame, their payloads, the initial ISP writes and subsequent settings. A small set of later adjustments came from comparing settled register snapshots across four runs. |
| [frame_day.h](../boards/defender-go-2k/media/frame_day.h) | A complete burst of 164 register writes from steady daylight operation. |
| [frame_night.h](../boards/defender-go-2k/media/frame_night.h) | The corresponding burst in night mode. Both tables use the same register offsets in the same order as the reference frame. |
| [gain_tables.h](../boards/defender-go-2k/media/gain_tables.h) | Register state reconstructed at frame boundaries and paired with the most recent sensor gain setting. The 22 gain levels share the daylight white balance and color matrix values so that changes in scene color do not become part of the gain adjustment. |
| [post_tables.h](../boards/defender-go-2k/media/post_tables.h) | Two settings sent after the first frame, a 652-byte lookup table and a 520-byte payload containing a tone curve and an enable word. |
| [encoder.h](../boards/defender-go-2k/media/encoder.h) | The encoder’s 120-byte channel attributes and 108-byte rate control record. These were previously embedded separately in the streaming service and diagnostic encoder. |

## Why the first frame was insufficient

Early tests produced a picture with clipped highlights and weak color even when register snapshots matched. The factory application sent two additional tables after streaming began. The generator took the bytes from those recorded requests. It checked the 258-entry tone curve against the sensor tuning file `sc3336p_mipi_day_attr.hex` and checked the final enable word separately.

The 516 curve bytes match the factory file at offset `0xcd0`. A 640-byte sequence in the lookup table also matches that file. These are observations of the factory settings. The project makes no claim of independent authorship of the underlying tuning data. See [third-party notices](../THIRD_PARTY.md).

## How Parapet uses the data

[Replay](../firmware/media/replay/parapet-replay.c) allocates fresh buffers and translates references into those allocations. It omits operations that depended on the original application's private display buffers. [Streamd](../firmware/services/parapet-streamd.c) fills in channel dimensions, keyframe interval, bitrate and other fields before sending the encoder records. The [diagnostic encoder](../firmware/media/venc-tap/parapet-venc-tap.c) uses the same base records.

The [standalone media build](building.md) verifies the [six checksums](../boards/defender-go-2k/media.sha256) before compiling. Raw recordings and the research tools that processed them remain outside this distribution. The headers are sufficient to build the programs, but reproducing the original measurements would require the matching hardware and capture data. A successful compile does not establish compatibility with another sensor or driver revision.
