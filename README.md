<div align="center">

<img src="docs/images/logo.svg" width="96" alt="">

# Freightarr

**Run Sonarr and Radarr on more than one server, and move titles between them from one page.**

</div>

![Series from two servers side by side in poster view](docs/images/posters.png)

If your library is spread over two machines, you have two of everything: two Sonarrs, two Radarrs, and a lot of `rsync` commands you have to get right. Freightarr shows both libraries side by side. When you move a show, it copies the files, checks them, adds the show to the other Sonarr with the same settings, and only then removes the original.

It is one Python file and one HTML file, with no packages to install.

## Features

- **One library view.** See every series and movie across your servers, with posters, progress and sizes for each one. Add, search, monitor, change quality or delete, one at a time or in bulk.
- **Move or copy titles.** Files go straight from server to server, with live progress. Moves are checked, by checksum unless you choose otherwise, before anything is deleted.
- **Eight transfer methods.** rsync, rclone, tar, SCP, network shares, and relayed versions for servers that can't reach each other.
- **Smart placement.** Rules such as "4K goes on this server if it has 200 GiB free" choose where new titles go.
- **Black bar removal.** Crops bars out of H.264 and HEVC films without re-encoding, so no quality is lost.
- **File browser.** A two-pane view for moving things Sonarr and Radarr don't track.
- **Health checks.** Tests every login, API key, folder and server-to-server link, and says what to fix.

<table>
  <tr>
    <td width="50%"><img src="docs/images/details.png" alt="Series page with seasons and move buttons"><br>Series page</td>
    <td width="50%"><img src="docs/images/queue.png" alt="Transfer queue with progress and speed"><br>Transfer queue</td>
  </tr>
  <tr>
    <td><img src="docs/images/rules.png" alt="Rules for smart placement and black bars"><br>Rules</td>
    <td><img src="docs/images/black-bars.png" alt="List of films with black bars"><br>Black bars</td>
  </tr>
  <tr>
    <td><img src="docs/images/transfer-methods.png" alt="Transfer method settings"><br>Transfer methods</td>
    <td><img src="docs/images/files.png" alt="Two-pane file browser"><br>File browser</td>
  </tr>
</table>

> [!NOTE]
> **This is an early release, and it can delete media.** Transfers and black bar removal have been tested with real Sonarr and Radarr installs, but not yet on many different setups. Copy one small title first, then move one, to check that yours works.

## Requirements

**The machine running Freightarr**

- Linux with Python 3.11 or newer and an SSH client
- It can be one of your media servers (simplest) or a separate machine

**Each media server**

- Linux with SSH access, Bash and the standard GNU tools. Debian, Proxmox and Unraid fit. A minimal BusyBox system such as plain Alpine does not.
- An SSH user that can read and write the media folders, usually root
- `rsync`, for the default transfer method
- `ffmpeg`, only for removing black bars
- Sonarr or Radarr with API v3 (Sonarr v3 or v4, Radarr v3 or newer)

## Install

These steps put Freightarr on one of your media servers, so only one SSH login is needed: from that server to the other. Run them as root.

```bash
apt install git rsync        # or your distribution's equivalent
git clone https://github.com/KBxR/freightarr.git
cd freightarr

mkdir -p /opt/freightarr
cp freightarr.py index.html /opt/freightarr/
cp freightarr.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now freightarr
```

At first it only listens on the machine itself. Open an SSH tunnel from your desktop:

```bash
ssh -L 7979:localhost:7979 root@YOUR-SERVER
```

Then go to <http://localhost:7979> and sign in with username `freightarr` and password `freightarr`.

To just try it out without installing anything, run `python3 freightarr.py` in the cloned folder.

### First-time setup

1. **Settings > General:** choose your own username and password. To open Freightarr without the tunnel, set **Open To** to **Any device on your network** and restart it.
2. **Settings > Servers:** add the server Freightarr runs on and tick **Freightarr runs on this server**. Then add the other one with its SSH address. **Test** shows its fingerprint the first time, and tells you what to run if your SSH key isn't on it yet.
3. **Settings > Clients:** add each Sonarr and Radarr with its URL and API key. **Test** lists the folders that need a path mapping.
4. **Settings > Transfers:** press **Test Method**. It sends a tiny file each way between your servers.

![Choosing a folder on a server](docs/images/folder-picker.png)

### Path mappings

Sonarr in a container might call a folder `/tv`, while the server it runs on calls it `/mnt/user/media/tv`. Freightarr copies files on the server, so it needs to know both. If the two paths are the same, you don't need a mapping.

### Update

```bash
cd freightarr && git pull
cp freightarr.py index.html /opt/freightarr/
systemctl restart freightarr
```

Let running transfers finish first. Your settings are kept.

## How a move works

1. Check that the files exist, the destination has room, and the title has no files there already.
2. Copy the files with the method you chose.
3. Read both copies back and compare checksums.
4. Add the title to the other Sonarr or Radarr, and wait until it has imported every file.
5. Tell the first Sonarr or Radarr to delete the title and its files.

If anything goes wrong before step 5, the original stays where it is. You can retry from the queue.

**Kept:** monitoring for the show and each season, series type, season folders and minimum availability.

**Not kept:** tags, monitoring of single episodes, and history.

## Transfer methods

rsync over SSH is the default and the best choice for most people. You can change the default, or pick another method for a single transfer.

| Method | Good for | After an interruption | Needs |
|---|---|---|---|
| rsync over SSH | Almost everything | Continues inside a file | `rsync` on both |
| rsync without encryption | Slow CPUs, on your own LAN only | Continues inside a file | `rsync` on both, ports 8730 to 8733 open on the destination |
| rsync through Freightarr | Servers that can't reach each other | Continues inside a file | `rsync` on both, your key in `ssh-agent` |
| Network share | An NFS or SMB share you already have | Continues inside a file | `rsync` on the server with the mount |
| rclone over SFTP | Copying several files at once | Skips finished files | `rclone` 1.64 or newer on the source |
| tar over SSH | Thousands of tiny files | Starts again | `tar` on both |
| tar through Freightarr | Servers that can't reach each other and have no rsync | Starts again | `tar` on both |
| SCP / SFTP | Servers with nothing but SSH | Starts again | OpenSSH 8.7 or newer |

There are also settings for bandwidth, SSH cipher, checksum type, up to four transfers at once, and hardlinks for transfers within one server.

If Freightarr runs on a separate machine, direct methods need OpenSSH 8.5 or newer on the source server.

## Rules

### Smart placement

When you add a title with **Choose the server for me**, the rules are tried from top to bottom, and the first match wins. A rule can match on quality profile, genre and year, and can ask for a minimum of free space. If nothing matches, the title goes to the server with the most free space.

This only applies to titles you add in Freightarr, not in Sonarr, Radarr or a request app.

### Removing black bars

Scan a library under **Rules > Black Bars** to see which films have bars, or make a rule that handles new files automatically. Scanning never changes a file.

- **H.264 and HEVC** films with bars above and below are cropped without re-encoding. Only the crop setting inside the video changes, so the rest of the picture stays identical.
- **Other formats**, and most films with bars at the sides, have to be re-encoded. That only happens if you allow it.
- **Films that change shape** are left alone. Freightarr looks at 40 places in each film and only removes what is black in all of them. A very short full-frame scene could be missed.
- **Dolby Vision** is always skipped, and **HDR** is never re-encoded. Only MKV and MP4 files are changed.
- **The original** can be kept, so you can restore it later, or discarded.

Try one film in your own player first, because a player has to respect the crop setting for this to work. You need free space for a second copy of the film while it runs, or two copies for an MP4.

Unraid doesn't include ffmpeg. Put a static build of `ffmpeg` and `ffprobe` in a folder, and set that folder under **Settings > Servers > More options**.

## Security

Freightarr can delete media and log in to your servers over SSH, so treat it like an admin tool.

- With the default password it only answers on `localhost`. You have to choose your own before opening it to your network.
- It uses plain HTTP. Keep it on your LAN or behind a VPN, and don't expose it to the internet.
- API keys are stored in the config file, which only your user can read. Passwords set in the page are stored as a hash.
- If Freightarr runs on a separate machine, your SSH key is forwarded to the source server during a direct transfer. Root on that server could use it while the transfer runs. You can turn this off under **Settings > Transfers**.

## Command line

| Command | What it does |
|---|---|
| `freightarr.py` | Starts the web page |
| `freightarr.py check` | Tests every login, API, folder and link |
| `freightarr.py login` | Sets a new username and password, and checks that they work |

Add `-c FILE` to use another config file.

Settings are saved in `~/.config/freightarr/config.toml`. You can also write that file by hand, starting from [`config.example.toml`](config.example.toml). The queue and history are in `~/.local/state/freightarr`.

## Questions

**I forgot my password.**
Run `python3 /opt/freightarr/freightarr.py login` on the server. It works while Freightarr is running, and signs in once to check the new password.

**I moved a title, but no space was freed.**
The file was probably hardlinked to a torrent that is still seeding. The torrent keeps its own copy until you remove it.

**A transfer stopped because the title already has files on the other server.**
Delete one side first, or press Retry to merge them. Files with the same name are replaced.

**I moved something under Files and Sonarr can't find it.**
The file browser doesn't tell Sonarr or Radarr what it moved. Use Series and Movies for anything in a library.

**Is there a Docker image?**
Not yet.

**Does it run on Windows?**
No, but you can open the page from a browser on Windows.
