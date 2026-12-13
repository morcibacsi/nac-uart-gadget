# NAC usb-serial exploit — RP2040 (Raspberry Pi Pico)

This is based on the work of jcmfernandes, psa-nac-usbserial-overflow at https://github.com/jcmfernandes/psa-nac-usbserial-overflow

Go ahead and read the original README for the full story. 

The original exploit was designed to run on a Raspberry Pi 5, which is overkill for the task. This repository provides a much smaller and cheaper alternative using the RP2040 microcontroller (Raspberry Pi Pico).

## Requirements

- Raspberry Pi Pico (RP2040), Pico W, or Pico 2 (RP2350) — any board
  whose USB port is connected to the RP2040/RP2350 native USB controller
- [Pico SDK](https://github.com/raspberrypi/pico-sdk) ≥ 1.5
- CMake ≥ 3.13, a cross ARM toolchain (`arm-none-eabi-gcc`), Python 3
- The pre-built payload blobs in `payloads/`

## Build

```
mkdir build && cd build
cmake -DPICO_SDK_PATH=/path/to/pico-sdk -DPAYLOAD=sed ..
make -j$(nproc)
```

Or let CMake fetch the SDK automatically:

```
mkdir build && cd build
cmake -DPICO_SDK_FETCH_FROM_GIT=on -DPAYLOAD=sed ..
make -j$(nproc)
```

This produces `nac-uart-gadget.uf2`.  The `-DPAYLOAD=` flag selects which
payload blob from `payloads/` to embed:

| Payload  | Effect |
|----------|--------|
| `reboot` | Sleep 5 s, `reboot -f` — safe chain test, no side effects **(default)** |
| `sed`    | Passwordless root on the UART console (sed `/etc/passwd`, no reboot) |
| `cfg`    | AA autoconnect flag (`/home/root/cfg`), no reboot |
| `both`   | `sed` + `cfg` in one shot |
| `telnet` | Root shell on TCP port 23 (`busybox nc`), gone at reboot |
| `splash` | Toyota logo on the head unit's screen (800×480 panels only) |

To embed a custom blob: `-DPAYLOAD_FILE=/path/to/blob`.

## Flash

1. Hold the **BOOTSEL** button on the Pico while plugging it into a PC
   (or while pressing the reset button, if your board has one).
2. The Pico appears as a USB mass-storage drive.
3. Copy `build/nac-uart-gadget.uf2` to the drive.  It ejects and reboots
   automatically.

The firmware is now permanently flashed.  Every subsequent power-on
starts the exploit immediately.

## Use

1. Plug the Pico's USB port into the **car's USB socket** with a
   micro-USB (or USB-C for Pico 2) → USB-A data cable.
2. The Pico powers up from the car's 5 V and starts serving the
   crafted descriptors.
3. Watch the LED:
   - **Slow blink** (1 Hz): waiting for connection
   - **Fast blink** (5 Hz): addressed, enumeration in progress
   - **Solid on**: `SET_CONFIGURATION` sent — exploit triggered

The head unit's kernel calls `usb_serial_probe()` during
SET_CONFIGURATION.  The overflow and payload execute at that moment.

For `reboot`: the head unit reboots by itself within ~30 s.
For `telnet`: connect to the car's wifi hotspot, then `nc <unit-ip> 23`.
For `splash`: the Toyota logo flashes on the screen.

## Debug output

UART0 on GPIO 0 (TX) and GPIO 1 (RX), 115200 baud.  Connect a USB-UART
adapter to see control requests and status messages.

## If nothing happens

- **No LED blink at all**: the Pico isn't getting power.  Try a
  different cable (some are charge-only).
- **Slow blink, never goes to fast**: the car didn't start enumeration.
  Try a different USB-A socket on the head unit, or a different cable.
- **Fast blink, never goes solid**: enumeration stalled before
  SET_CONFIGURATION.  Check UART output for which request failed.
- **Solid LED but car doesn't reboot** (with `reboot`/`sed`/`both`
  payload): the config descriptor was accepted but the payload didn't
  run.  Rebuild with the latest payload blobs from `lab/gen_blob.py`.

## Notes

- The firmware starts serving as soon as the Pico powers up.  To
  re-flash, hold BOOTSEL while connecting to a PC.
- Every power cycle restarts the exploit from scratch. It was only tested on NAC Wave 4 units (all firmware versions)
- The RP2040 USB is Full Speed (12 Mbps), same as the Pi deployment.


## See also

* [open-my-nac](https://github.com/ludwig-v/open-my-nac) by ludwig-v
* [psa-nac-usbserial-overflow](https://github.com/jcmfernandes/psa-nac-usbserial-overflow) by jcmfernandes
* [nac-shell-bridge](https://github.com/morcibacsi/nac-shell-bridge)
* [PSA NAC toolbox](https://github.com/morcibacsi/psa-nac-toolbox)