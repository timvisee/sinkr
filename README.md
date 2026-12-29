# sinkr

A trap for bots, running on an NXP FRDM-MCXN947 board. It pretends to be 14
kinds of server (SSH, Telnet, web, databases and more) and answers as slowly as
it can, so bots stay connected and waste their time. Nothing a bot sends is
ever executed.

Some traps hold a conversation first, because bots leave when an answer makes
no sense. SSH and Telnet ask for a login, refuse most first tries, and then show
a fake shell with canned answers. PostgreSQL, MySQL, Redis, VNC, Remote Desktop
and Android debugging let everyone in and then answer the first real question
forever. FTP and Email take logins and commands until one gets an endless answer.
Half of the FTP bots get an endless greeting instead, which patient ones sit
through for hours: see `CONFIG_SINKR_FTP_TALK_PERCENT`.

A stats page on port 4040 shows who is stuck, what they tried, and how much
time they lost.

![The board on top of a network switch, with its light glowing green](docs/device.jpg)

*The board at 40C3. Green means online and less than half full.*

![The stats page on a laptop: stuck bots, traps, longest visits, passwords and commands](docs/screenshot.png)

*Sample data: the addresses, logins and numbers are made up.*

## Stats page

Open `http://<board address>:4040/`. The board prints its address on the serial
console. Type the `http://`, because port 443 is a trap. So is port 80.

- **User name:** `sinkr`
- **Password:** the one from `secret.conf`, see below

Open `/reset` on the same port to set all stats back to zero.

The page shows **every login that bots try, passwords included, in plain text**,
and the board saves them. If you or a visitor types a real password into a trap,
it is on the page until you reset it. SSH, Telnet, FTP, Email, web logins,
PostgreSQL and Redis can show passwords. MySQL and VNC only ever send a scrambled form.

## Setting the password

The password is built into the firmware. It comes from `secret.conf` in the
root of this project:

```
CONFIG_SINKR_PASSWORD="your password"
```

- If the file does not exist, `./build.sh board` creates it with a random
  password.
- To change the password, edit the file, then build and flash again.
- Git ignores the file. Never commit it.
- An empty password turns the login off, and anyone can see and reset the stats.
- The user name is always `sinkr`.

The page uses plain HTTP, so the password can be read by others on the network.
Do not use one that you use elsewhere, and pick a long one: the page is on the
public internet and does not limit how often someone can guess.

## Building and flashing

You need Zephyr 4.5.1 in `~/zephyrproject`, with a Python environment in
`.venv` that has `west` and `pyocd`, and Zephyr SDK 1.0.1. Set `ZEPHYR_BASE` if
Zephyr lives elsewhere.

On Linux, install the USB rule once, so that you can flash without root:

```
sudo install -m 644 tools/60-mcu-link.rules /etc/udev/rules.d/
sudo udevadm control --reload && sudo udevadm trigger
```

Connect USB port J17 and Ethernet, then:

```
./build.sh board
./build.sh flash
```

The serial console is on `/dev/ttyACM0` at 115200 baud. Saved stats survive
flashing.

## Tests

The same code runs as a Linux program. The tests need `dnsmasq` but no root, and
stay off the real network:

```
./build.sh sim
tests/sim.sh build/sim/zephyr/zephyr.exe
```
