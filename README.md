# unifi-cisco-ap

**Shows a Cisco Catalyst 9130 access point in UniFi Network as a U6 Pro, and lets UniFi manage its Wi-Fi.**

It is one small Go program that runs on the access point itself, as a Cisco IOx app. It works through the Catalyst 9800
controller the AP is joined to: it reads the AP's state from there and applies UniFi's settings there.

## What works

| In UniFi | On the Cisco |
|---|---|
| Wi-Fi networks: name, password, hidden, WPA2, WPA2/WPA3, WPA3 | Creates and updates WLANs on the 9800 |
| Clients with signal, speed, traffic and network | From the 9800's client details |
| 5 GHz channel, width and transmit power | Changed only where they differ from the current setting |
| Channel use, interference, noise and retries | From the AP's radio statistics |
| Locate | Flashes the AP's LED |
| Restart | Restarts the AP |

**Not supported:**

- **2.4 GHz radio settings.** The adapter never turns that radio on or off or changes its channel or power.
- **VLANs per Wi-Fi network.** Every network uses `default-policy-profile`, so a network that UniFi puts on another VLAN
  still lands on that profile's VLAN.
- **Firmware updates.** Pressing Update only changes the version number that UniFi displays.

## How it works

```mermaid
flowchart LR
    UNIFI["UniFi Network"] <-- "status every 5 s<br/>settings, commands" --> APP["unifiap<br/>IOx app on the C9130"]
    APP <-- "SSH: read state,<br/>apply settings" --> WLC["Catalyst 9800<br/>controller"]
    WLC -- "CAPWAP" --> RADIO["C9130 radios"]
```

The program logs in to the 9800 with its own SSH key and only accepts the controller's pinned host key. Traffic to UniFi
uses AES-128-GCM, and altered replies are rejected. Wi-Fi passwords are never logged or saved in readable form.

## Requirements

- A Catalyst 9130AX access point joined to a Catalyst 9800 controller. Developed on a C9130AXI-B with a 9800-CL running
  IOS-XE 26.2.1.
- Application hosting available on the AP: `show ap apphost summary` must say it is hardware capable.
- To build: Go 1.26, `mke2fs`, a static arm64 `busybox`, and Cisco's
  [ioxclient](https://developer.cisco.com/docs/iox/iox-resource-downloads/).

## Install

> [!WARNING]
> **UniFi takes over the Wi-Fi.** WLANs that did not come from UniFi are removed from `default-policy-tag` and shut down.
> They are not deleted. Back up the controller first: `copy running-config bootflash:before-unifi.cfg`

**1. Give the adapter a login on the controller**

```sh
ssh-keygen -t ed25519 -N "" -C "" -f unifiap.key
awk '{print $2}' unifiap.key.pub | base64 -d | sha256sum | cut -c1-64 | tr a-f A-F     # the key hash
```

On the 9800, in configuration mode:

```
username unifiap privilege 15 secret <long random password>
ip ssh pubkey-chain
 username unifiap
  key-hash ssh-ed25519 <key hash>
```

**2. Turn on application hosting**

```
ap profile <the AP's join profile>
 apphost
```

This applies to every AP that uses the profile. After a minute, `show ap apphost summary` should say `Up`.

**3. Fill in your details**

```sh
cp unifiap.example.json unifiap.json
ssh-keyscan -t rsa <controller> | ssh-keygen -lf -     # the value for Pin
```

| Setting | Value |
|---|---|
| `Addr` | Controller address, with `:22` |
| `Host` | Controller hostname, exactly as in its prompt |
| `AP`, `MAC` | AP name and Ethernet MAC from `show ap summary` |
| `User`, `Pin` | The login from step 1, and the controller's host key fingerprint |
| `Inform` | `http://<UniFi controller>:8080/inform` |

**4. Try it from your computer**

```sh
UNIFIAP_DIR=$PWD go run . --selftest
```

This logs in to the controller, builds a few reports and saves the last one as `shadow.json`. It sends nothing to UniFi and
changes nothing.

**5. Build and install the app**

```sh
BUSYBOX=<static arm64 busybox> IOXCLIENT=<ioxclient> package/build.sh

ioxclient application install unifiap package/out/package.tar
ioxclient application activate unifiap --payload package/activation.json
ioxclient application appdata upload unifiap unifiap.json unifiap.json
ioxclient application appdata upload unifiap unifiap.key unifiap.key
ioxclient application start unifiap
```

`ioxclient` asks for a profile the first time: use the AP's address, port 8443, and the AP login from its join profile.

**6. Go live**

The app starts in shadow mode: it builds reports but sends nothing. When `status.json` looks right, switch it on:

```sh
ioxclient application appdata view unifiap status.json
echo live > mode
ioxclient application appdata upload unifiap mode mode
```

The AP then appears in UniFi under Devices as a U6 Pro. Click Adopt.

## Control files

These live in the app's `appdata`. IOx won't overwrite a file, so delete the old one before uploading a new one.

| File | Effect |
|---|---|
| `mode` | `live` reports to UniFi; anything else, or no file, is shadow mode |
| `STOP` | Pauses the adapter while it exists |
| `WIFI_DRY` | Writes planned Wi-Fi changes to `wifi_plan.txt` instead of applying them |
| `status.json` | Written every 30 s: last reply, timing, errors, recent log |
| `last_cfg.txt` | The last settings UniFi sent, without passwords or keys |
| `state.json` | Adoption key and state. Keep it private |

The adapter also logs to the controller: `show logging | include UNIFI-APN`.

## Code

| File | What it does |
|---|---|
| `main.go` | Main loop, control files, applying changes |
| `collect.go`, `radiostats.go`, `phyrate.go` | Reading the AP's state from the 9800 |
| `build.go` | The report UniFi receives |
| `reply.go`, `wifi.go`, `radio.go` | UniFi's settings turned into 9800 commands |
| `tnbu.go` | UniFi's packet format: snappy and AES-128-GCM |
| `cli.go` | SSH session to the controller |
| `package/` | IOx package |

`go test ./...` runs against recorded, anonymized controller output.

## Known limits

- **First-time adoption with this version is untested.** The AP it was developed on was adopted by an earlier Tcl prototype,
  and the adoption was carried over.
- **This exact version has not been installed on an AP yet.** It adds the `Inform` setting to the copy running on that AP. It
  has passed the self-test against the real controller, and the built package has been checked on an ARM64 emulator.

---

Not affiliated with or supported by Cisco or Ubiquiti. The switch version is
[unifi-cisco-switch](https://github.com/keganpowers34/unifi-cisco-switch).
