<p align="center">
  <img src="https://raw.githubusercontent.com/sinayokotech/unapp/main/docs/logo.svg" alt="unapp logo" width="360">
</p>

<h1 align="center">unapp</h1>

<p align="center"><em>Control any Bluetooth gadget without its app.</em></p>

<p align="center">
  <a href="https://pypi.org/project/unapp/"><img src="https://img.shields.io/pypi/v/unapp" alt="PyPI version"></a>
  <a href="https://github.com/sinayokotech/unapp/actions/workflows/ci.yml"><img src="https://github.com/sinayokotech/unapp/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="no dependencies">
  <a href="https://github.com/sinayokotech/unapp/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://github.com/sinayokotech/unapp#install">Install</a> ·
  <a href="https://github.com/sinayokotech/unapp#with-your-own-gadget">Your gadget</a> ·
  <a href="https://github.com/sinayokotech/unapp#checked-against-real-gadgets">Real results</a> ·
  <a href="https://github.com/sinayokotech/unapp#limits">Limits</a> ·
  <a href="https://github.com/sinayokotech/unapp#contributing">Contributing</a>
</p>

Use the app once while your phone records. unapp works out the protocol and writes a Python driver you can read, edit and run.

<p align="center">
  <img src="https://raw.githubusercontent.com/sinayokotech/unapp/main/docs/demo.svg" alt="Messages sent by an app to a real LED strip: off, on, green, red, blue, then a brightness slider. Below, the Python function unapp wrote from them." width="800">
</p>

LED strips, desk lamps, fans, toys, label printers: many only work through an app that wants an account, shows ads, or will disappear one day. People reverse engineer them by hand, one gadget at a time. unapp automates most of that work.

## Install

Requires Python 3.10+. No dependencies.

```bash
pip install unapp
```

## Try it on a real lamp capture

The picture above comes from a BJ_LED strip, recorded by [@8none1](https://github.com/8none1/bj_led). Download [btsnoop_hci.2.log](https://github.com/8none1/bj_led/blob/main/bt_snoops/btsnoop_hci.2.log), then:

```bash
unapp btsnoop_hci.2.log               # list the commands
unapp btsnoop_hci.2.log -o lamp.py    # write the driver
```

## With your own gadget

1. **Record.** On Android, open *Developer options*, set *Enable Bluetooth HCI snoop log* to **Enabled**, then turn Bluetooth off and on.
2. **Use the app.** Connect, then press one button at a time, with a few seconds between presses. Move each slider to at least three positions. Note what you did and when.
3. **Get the log.** With [adb](https://developer.android.com/tools/adb) installed: `adb bugreport bugreport.zip`
4. **Generate the driver.**

```bash
unapp bugreport.zip                                    # see what was found
unapp bugreport.zip -d AA:BB:CC:DD:EE:FF -o lamp.py    # write the driver
pip install bleak
python lamp.py                                         # list the commands you can send
```

Match the `sent at` times with your notes to know what each command does, then rename the functions.

> A capture holds **everything** your phone sent over Bluetooth, keyboards and watches included. unapp runs offline and uploads nothing. Do not post your capture in public.

## What it works out

- **Commands**: messages are grouped by the bytes they share.
- **Parameters**: the bytes that change, with the values seen.
- **Checksums**: sum, negated sum, XOR, CRC-8, CRC-8/MAXIM and CRC-16/MODBUS, with a header or footer byte left out if needed. A checksum is only reported if it holds for every message of that length, with enough different ones to rule out a coincidence.
- **Message counters**: some gadgets number their messages, the driver does it too.
- **The driver**: one readable file that recomputes the checksum, so you can send values the app never sent.

The same capture always gives the same result.

## Checked against real gadgets

These lamps were reverse engineered by hand by [@8none1](https://github.com/8none1), who also published the captures. unapp was run on 8 of them:

| Lamp | Result |
|---|---|
| [BJ_LED](https://github.com/8none1/bj_led) | Finds on, off, color and effects, as documented by hand |
| [Zengge LEDnetWF](https://github.com/8none1/zengge_lednetwf) | Finds the message counter, the checksum and the color bytes, as documented by hand. With few messages, on, off and color can come out as one command |
| [iDeal LED](https://github.com/8none1/idealLED) | Not decoded: the messages look encrypted, and unapp says so |

The generated drivers rebuild all 409 captured messages byte for byte. They have **not** been used to control a physical gadget yet: if you try one, please open an issue, whether it works or not.

## Limits

- Bluetooth Low Energy only, with Android logs (btsnoop).
- Gadgets that encrypt their own messages or need a login handshake will usually not work with a simple replay.
- The fewer messages you record, the less it can tell a command from a parameter.
- If Android cached the gadget's services, UUIDs are missing: forget the device, restart Bluetooth and record again.

Use it on devices you own. Be careful with anything that heats, moves, locks or touches your health.

## Contributing

The most useful report says which gadget, what you pressed, and what unapp printed. To add a checksum, add a function to `unapp/checksums.py`. Run the tests with:

```bash
python -m unittest discover -s tests
```

## License

MIT
