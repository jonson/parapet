# Video encoding

Set each stream independently in **Streams → Edit encoding**. Saving interrupts both streams for a few seconds.

## Rate control

The selected bitrate is a target for CBR and an upper limit over time for VBR and AVBR. Short bursts can exceed it.

| Mode | Behaviour | Use case |
| --- | --- | --- |
| **AVBR** Adaptive variable bitrate (default) | Lowers the target during still periods and raises it as motion returns. | A driveway that’s empty most of the day. |
| **CBR** Constant bitrate | Tries to hold the selected rate. Fast motion can lose detail as compression increases. | A network link with a fixed bandwidth budget. |
| **VBR** Variable bitrate | Uses more bits for complex frames and fewer for simple ones, up to the configured limit. | A detailed scene where image quality takes priority. |

## AVBR or VBR?

On a quiet street, **VBR** can use more data to preserve fine detail like brickwork. **AVBR** can reduce the bitrate while the street is empty and raise it when a car passes.

Compare the measured bitrate in **Live → Stats** with the scene still and again during motion.

## Keyframes and frame rate

A keyframe contains a complete picture. Shorter intervals let a client start decoding sooner, at the cost of more frequent full frames. The default interval of 60 frames is four seconds at 15 fps.

The substream supports 15, 10, 5, 3 or 1 fps. Changing it leaves the main stream at 15 fps.
