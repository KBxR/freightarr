#!/usr/bin/env python3
"""Freightarr: manage Sonarr and Radarr on several servers, and move titles between them.

Standard library only (Python 3.11+). Files travel by rsync, rclone, tar, scp or a network share.

  freightarr.py            run the web interface
  freightarr.py login      set the username and password, for example when you forgot them
  freightarr.py check      test every API, SSH login, path mapping and server-to-server hop
"""
import argparse
import copy as copying
import collections
import concurrent.futures
import functools
import getpass
import hashlib
import hmac
import http.cookies
import json
import os
import pathlib
import posixpath
import pwd
import random
import re
import secrets
import shlex
import signal
import subprocess
import sys
import threading
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = pathlib.Path(__file__).resolve().parent
STATE = pathlib.Path(os.environ.get("XDG_STATE_HOME") or pathlib.Path.home() / ".local/state") / "freightarr"
GIB = 1024 ** 3
IMPORT_TIMEOUT = 15 * 60  # how long to wait for the destination app to see the files


# How files can travel. "relay" methods pass through the machine running Freightarr; the others go straight
# from server to server. "resume" says what happens to a half-copied transfer when it is retried.
METHODS = {
    "rsync": dict(name="rsync over SSH", tools=["rsync"], resume="Picks up inside a file",
                  about="Encrypted and direct. The best choice unless you have a reason to pick another."),
    "rsync-daemon": dict(name="rsync without encryption", tools=["rsync"], resume="Picks up inside a file",
                         about="Freightarr starts a temporary rsync daemon on the destination, protected by a one-time password. "
                               "Fastest on slow CPUs. Files cross the network unencrypted, so use it only on your own LAN."),
    "rsync-relay": dict(name="rsync through Freightarr", tools=["rsync"], resume="Picks up inside a file", relay=True,
                        about="For servers that can’t reach each other. The connection is tunnelled through this machine and stays "
                              "encrypted from end to end. Needs your key in ssh-agent."),
    "mount": dict(name="Network share", tools=["rsync"], resume="Picks up inside a file",
                  about="Uses an NFS or SMB share that one server already has mounted from the other. Add the share under the "
                        "server’s settings first."),
    "rclone": dict(name="rclone over SFTP", tools=["rclone"], resume="Skips finished files",
                   about="Copies several files at once, which helps on fast networks with many episodes. Needs rclone 1.64 or "
                         "newer on the source."),
    "tar": dict(name="tar over SSH", tools=["tar"], resume="Starts again",
                about="One continuous stream. Quick for thousands of tiny files, and works without rsync."),
    "tar-relay": dict(name="tar through Freightarr", tools=["tar"], resume="Starts again", relay=True,
                      about="For servers that can’t reach each other and have no rsync. Uses this machine’s own SSH logins."),
    "scp": dict(name="SCP / SFTP", tools=["scp"], resume="Starts again",
                about="Plain SFTP copying. Needs only SSH, version 8.7 or newer."),
}
HASHES = {"sha256": "sha256sum", "b2": "b2sum", "md5": "md5sum", "size": None}
CIPHERS = ["", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"]
TRANSFER_DEFAULTS = dict(method="rsync", verify="sha256", verify_copies=False, simultaneous=1, bandwidth_limit=0, ssh_cipher="",
                         forward_agent=True, hardlinks=False, rclone_transfers=4, daemon_port=8730)
MAX_SIMULTANEOUS = 4


def option(name):
    return CONFIG["transfer"].get(name, TRANSFER_DEFAULTS[name])


def limit_mib():
    """Bandwidth limit in MiB/s. Accepts 80 as well as rsync's own style, "80M"."""
    text = str(option("bandwidth_limit") or 0).strip().upper()
    if not (m := re.fullmatch(r"(\d+(?:\.\d+)?)([KMG]?)", text)):
        raise Problem(f"“{text}” is not a bandwidth limit. Use a number in MiB per second.")
    return float(m[1]) * {"K": 1 / 1024, "": 1, "M": 1, "G": 1024}[m[2]]


class Problem(Exception):
    """An error whose message is meant to be shown to the person using the app."""


class Cancelled(Exception):
    pass


# ---------------------------------------------------------------- servers

class Server:
    def __init__(self, raw):
        self.name = raw["name"]
        if not re.fullmatch(r"[\w. -]+", self.name) or self.name != self.name.strip():
            raise Problem("A server name can use letters, numbers, spaces, dots, dashes and underscores.")
        self.ssh = raw.get("ssh", "")            # "" means the machine running Freightarr
        for address in (self.ssh, raw.get("peer_ssh", "")):
            if address and not re.fullmatch(r"(?:[\w.][\w.-]*@)?[\w.:][\w.:-]*", address):
                raise Problem(f"“{address}” is not a valid SSH address. Use the form root@192.168.1.10.")
        self.port = int(raw.get("port", 22))
        self.key = os.path.expanduser(raw.get("key", ""))
        self.peer_ssh = raw.get("peer_ssh") or self.ssh      # address other servers use to reach it
        self.peer_port = int(raw.get("peer_port", self.port))
        self.chown = raw.get("chown", "")
        self.chmod = raw.get("chmod", "")
        self.ffmpeg = clean(raw["ffmpeg"]) if raw.get("ffmpeg") else ""  # folder with ffmpeg and ffprobe
        self.browse = [clean(p) for p in raw.get("browse", [])]
        # Shares of other servers that are mounted here: {server, path (there), at (here)}
        self.mounts = [{"server": m["server"], "path": clean(m["path"]), "at": clean(m["at"])} for m in raw.get("mounts", [])]
        if self.chmod and not re.fullmatch(r"[DF]?[0-7]{3,4}(,[DF]?[0-7]{3,4})*", self.chmod):
            raise Problem("Permissions look like D775,F664.")
        if self.chown and not re.fullmatch(r"[\w.-]+(:[\w.-]+)?", self.chown):
            raise Problem("Owner looks like 99:100 or nobody:users.")
        self.apps = []
        for a in raw.get("app", []):
            self.apps.append(App(self, a))
        if not self.browse:
            self.browse = sorted({h for a in self.apps for _, h in a.paths})

    @property
    def local(self):
        return not self.ssh

    def argv(self, cmd, transfer=False, tty=False, extra=()):
        """Wrap a command so that it runs on this server. Transfers get their own connection, because
        only that one carries the forwarded key."""
        if self.local:
            return list(cmd)
        out = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
               "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4", "-p", str(self.port)]
        if self.key:
            out += ["-i", self.key]
        if transfer:
            out += ["-o", "ControlPath=none", "-o", "LogLevel=ERROR"]
            if tty:  # with a tty, cancelling here also stops rsync over there
                out += ["-tt"]
            if option("forward_agent"):
                out += ["-A"]
            if option("ssh_cipher"):
                out += ["-c", option("ssh_cipher")]
            out += extra
        else:
            out += ["-o", "ControlMaster=auto", "-o", f"ControlPath={STATE}/ssh-%C", "-o", "ControlPersist=60"]
        return out + [self.ssh, shlex.join(cmd)]

    def run(self, cmd, timeout=120, check=True):
        try:
            p = subprocess.run(self.argv(cmd), capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise Problem(f"{self.name}: “{cmd[0]}” took longer than {timeout} seconds.")
        except FileNotFoundError:
            raise Problem(f"{cmd[0] if self.local else 'ssh'} is not installed on this machine.")
        err = p.stderr.decode(errors="replace").strip()
        if p.returncode == 255 and not self.local:
            raise Problem(f"SSH to {self.name} failed: {ssh_hint(err)}")
        if check and p.returncode:
            raise Problem(f"{self.name}: {err or cmd[0] + ' exited with code ' + str(p.returncode)}")
        return p.returncode, p.stdout.decode(errors="surrogateescape")

    def tool(self, name):
        return posixpath.join(self.ffmpeg, name) if self.ffmpeg else name

    def resolve(self):
        """What ssh makes of this address, including anything in ~/.ssh/config."""
        text = subprocess.run(["ssh", "-G", "-p", str(self.port), self.ssh], capture_output=True, text=True).stdout
        return dict(line.split(" ", 1) for line in text.splitlines() if " " in line)

    def host_key(self):
        """The host key Freightarr itself trusts for this server, so other servers can be told to expect it."""
        if not hasattr(self, "_key"):
            c, self._key = self.resolve(), None
            host, port = c.get("hostname", ""), c.get("port", "22")
            name, found = host if port == "22" else f"[{host}]:{port}", []
            for f in c.get("userknownhostsfile", "").split() + c.get("globalknownhostsfile", "").split():
                out = subprocess.run(["ssh-keygen", "-F", name, "-f", os.path.expanduser(f)], capture_output=True, text=True).stdout
                found += [x.split()[1:3] for x in out.splitlines() if x and x[0] not in "#@"]
            for kind in ("ssh-ed25519", "ecdsa-", "ssh-rsa"):
                self._key = self._key or next((k for k in found if k[0].startswith(kind)), None)
        return self._key

    def mounted(self, owner, path):
        """Where this server sees a path of another server through a mounted share, or None."""
        for m in sorted(self.mounts, key=lambda m: -len(m["path"])):
            if m["server"] == owner.name and (path == m["path"] or path.startswith(m["path"].rstrip("/") + "/")):
                return clean(m["at"] + "/" + path[len(m["path"]):])

    def test(self, flag, path):
        return self.run(["test", flag, path], check=False)[0] == 0

    def exists(self, path):
        return self.test("-e", path) or self.test("-L", path)

    def size(self, path):
        return int(self.run(["du", "-sb", "--", path], timeout=1800)[1].split()[0])

    def free(self, path):
        return int(re.search(r"(\d+)\s+\d+%", self.run(["df", "-PB1", "--", path])[1])[1])

    def within_browse(self, path, strict=False):
        path = clean(path)
        return any((path == r and not strict) or path.startswith(r.rstrip("/") + "/") for r in self.browse)

    def listing(self, path):
        path = clean(path)
        if not self.within_browse(path):
            raise Problem(f"{path} is outside the folders listed under “browse” for {self.name}.")
        out = self.run(["find", path + "/", "-mindepth", "1", "-maxdepth", "1",
                        "-printf", r"%Y\t%s\t%T@\t%f\0"])[1]
        rows = []
        for line in filter(None, out.split("\0")):
            kind, size, mtime, name = line.split("\t", 3)
            if name.encode(errors="surrogateescape").decode(errors="replace") != name:
                continue  # not valid UTF-8, cannot survive a round trip through JSON
            rows.append({"name": name, "dir": kind == "d", "size": int(size), "mtime": int(float(mtime))})
        return sorted(rows, key=lambda r: (not r["dir"], r["name"].lower()))


def clean(path):
    if not path.startswith("/"):
        raise Problem(f"“{path}” is not an absolute path.")
    return posixpath.normpath("/" + path.lstrip("/"))


def ssh_hint(err):
    last = err.splitlines()[-1] if err else "no reason given"
    if "Permission denied" in err:
        return last + " Install your public key there with ssh-copy-id."
    if "Host key verification failed" in err:
        return "its host key is not trusted yet. Open the server under Settings and press Test."
    return last


# ---------------------------------------------------------------- Sonarr / Radarr

class App:
    """One Sonarr or Radarr instance."""

    def __init__(self, server, raw):
        self.server = server
        self.kind = raw["kind"]
        if self.kind not in ("sonarr", "radarr"):
            raise Problem(f"{server.name}: app kind must be “sonarr” or “radarr”, not “{self.kind}”.")
        if "/" in raw.get("name", ""):
            raise Problem("A client name can’t contain a slash.")
        self.name = raw.get("name", self.kind)
        self.id = f"{server.name}/{self.name}"
        self.url = raw["url"].rstrip("/")
        if not re.match(r"https?://[^/]", self.url):
            raise Problem("The URL has to start with http:// or https://, for example http://192.168.1.10:8989.")
        self.key = raw["api_key"]
        # Longest prefix first, so that /tv/anime wins over /tv.
        self.paths = sorted(((clean(a), clean(b)) for a, b in raw.get("paths", {}).items()),
                            key=lambda p: -len(p[0]))
        self.tv = self.kind == "sonarr"
        self.noun = "series" if self.tv else "movie"
        self.ref = "tvdbId" if self.tv else "tmdbId"
        self.ids_key = "seriesIds" if self.tv else "movieIds"

    def host_path(self, path):
        """Translate a path as the app sees it (in its container) to the path on the server."""
        path = clean(path)
        for inside, outside in self.paths:
            if path == inside or path.startswith(inside.rstrip("/") + "/"):
                return clean(outside + "/" + path[len(inside):])
        if self.paths:
            raise Problem(f"{self.id} uses {path}, which none of its “paths” entries cover.")
        return path

    def call(self, method, path, body=None, timeout=60, **query):
        url = f"{self.url}/api/v3/{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        req = urllib.request.Request(url, method=method, headers={"X-Api-Key": self.key, "Accept": "application/json"})
        if body is not None:
            req.data = json.dumps(body).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                text = r.read()
        except urllib.error.HTTPError as e:
            raise Problem(f"{self.id}: {self.explain(e)}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise Problem(f"{self.id} did not answer at {self.url}: {getattr(e, 'reason', e)}")
        try:
            return json.loads(text) if text.strip() else None
        except ValueError:
            raise Problem(f"{self.id}: {self.url} answered, but not with JSON. Check the URL and its base path.")

    @staticmethod
    def explain(e):
        if e.code == 401:
            return "the API key was rejected."
        try:
            data = json.loads(e.read())
            if isinstance(data, list):
                return "; ".join(x.get("errorMessage", str(x)) for x in data)
            return data.get("message") or data.get("title") or f"HTTP {e.code}"
        except Exception:
            return f"HTTP {e.code}"

    # -- reading

    def items(self):
        return self.call("GET", self.noun)

    def item(self, id_):
        return self.call("GET", f"{self.noun}/{int(id_)}")

    def find(self, ref):
        return next((i for i in self.items() if i.get(self.ref) == ref), None)

    def profiles(self):
        return [{"id": p["id"], "name": p["name"]} for p in self.call("GET", "qualityprofile")]

    def roots(self):
        return [{"path": r["path"], "free": r.get("freeSpace")} for r in self.call("GET", "rootfolder")]

    def files(self, item):
        s = item.get("statistics") or {}
        if self.tv:
            return s.get("episodeFileCount", 0)
        return s.get("movieFileCount", 1 if item.get("hasFile") else 0)

    def summary(self, i):
        s = i.get("statistics") or {}
        return {"id": i["id"], "files": self.files(i),
                "wanted": s.get("episodeCount", 0) if self.tv else 1,
                "size": s.get("sizeOnDisk", i.get("sizeOnDisk", 0)), "monitored": i["monitored"],
                "profile": i["qualityProfileId"], "path": i["path"], "status": i.get("status", ""),
                "added": i.get("added", "")}

    def details(self, i):
        """What the detail page needs on top of the summary."""
        seasons = []
        for s in sorted(i.get("seasons") or [], key=lambda s: -s["seasonNumber"]):
            t = s.get("statistics") or {}
            seasons.append({"number": s["seasonNumber"], "monitored": s["monitored"], "files": t.get("episodeFileCount", 0),
                            "wanted": t.get("episodeCount", 0), "size": t.get("sizeOnDisk", 0)})
        return {**self.summary(i), "ref": i[self.ref], "title": i["title"], "year": i.get("year"), "overview": i.get("overview", ""),
                "genres": i.get("genres") or [], "runtime": i.get("runtime"), "seasons": seasons,
                "by": i.get("network") or i.get("studio") or "", "certification": i.get("certification", ""),
                "file": (i.get("movieFile") or {}).get("relativePath", ""),
                "quality": (((i.get("movieFile") or {}).get("quality") or {}).get("quality") or {}).get("name", "")}

    def image(self, id_, name):
        req = urllib.request.Request(f"{self.url}/api/v3/mediacover/{int(id_)}/{name}", headers={"X-Api-Key": self.key})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                kind = r.headers.get_content_type()
                return (kind, r.read()) if kind in ("image/jpeg", "image/png", "image/webp") else None
        except (urllib.error.URLError, TimeoutError, OSError):
            return None

    # -- changing

    def command(self, name, wait=False, cancel=None, **args):
        c = self.call("POST", "command", {"name": name, **args})
        while wait and c["status"] not in ("completed", "failed", "aborted", "cancelled", "orphaned"):
            pause(1, cancel)
            c = self.call("GET", f"command/{c['id']}")
        return c

    def search(self, ids):
        if self.tv:
            for i in ids:
                self.command("SeriesSearch", seriesId=i)
        else:
            self.command("MoviesSearch", movieIds=ids)

    def refresh(self, ids, **kw):
        if self.tv:
            for i in ids:
                self.command("RefreshSeries", seriesId=i, **kw)
        else:
            self.command("RefreshMovie", movieIds=ids, **kw)

    def rescan(self, id_, cancel):
        if self.tv:
            self.command("RescanSeries", wait=True, cancel=cancel, seriesId=id_)
        else:
            self.command("RescanMovie", wait=True, cancel=cancel, movieId=id_)

    def season(self, id_, number, monitored):
        item = self.item(id_)
        for s in item["seasons"]:
            if s["seasonNumber"] == number:
                s["monitored"] = monitored
        self.call("PUT", f"{self.noun}/{int(id_)}", item)

    def edit(self, ids, **changes):
        self.call("PUT", f"{self.noun}/editor", {self.ids_key: ids, **changes})

    def delete(self, id_, files):
        flag = "addImportListExclusion" if self.tv else "addImportExclusion"
        self.call("DELETE", f"{self.noun}/{int(id_)}", timeout=600,
                  **{"deleteFiles": str(bool(files)).lower(), flag: "false"})

    def lookup(self, term):
        return self.call("GET", f"{self.noun}/lookup", term=term)

    def add(self, ref, profile, monitored, path=None, root=None, search=False, like=None):
        found = self.lookup(("tvdb:" if self.tv else "tmdb:") + str(ref))
        if not found:
            raise Problem(f"{self.id} could not look up {self.ref} {ref}.")
        body = found[0]
        body.pop("id", None)
        body.update(qualityProfileId=profile, monitored=monitored)
        if path:
            body["path"] = path
            body.pop("rootFolderPath", None)
        else:
            body["rootFolderPath"] = root
            body.pop("path", None)
        if self.tv:
            body["seasonFolder"] = True
            body["addOptions"] = {"searchForMissingEpisodes": search}
            try:  # Sonarr v3 insists on a language profile, v4 ignores it
                body["languageProfileId"] = self.call("GET", "languageprofile")[0]["id"]
            except (Problem, IndexError, KeyError, TypeError):
                body["languageProfileId"] = 1
            for s in body.get("seasons", []):
                s["monitored"] = monitored and s["seasonNumber"] > 0
            if like:
                body.update(seasonFolder=like.get("seasonFolder", True), seriesType=like.get("seriesType", "standard"))
                on = {s["seasonNumber"]: s["monitored"] for s in like.get("seasons", [])}
                for s in body.get("seasons", []):
                    s["monitored"] = on.get(s["seasonNumber"], monitored)
        else:
            body["minimumAvailability"] = (like or {}).get("minimumAvailability", "released")
            body["addOptions"] = {"searchForMovie": search}
        return self.call("POST", self.noun, body, timeout=120)


def pause(seconds, cancel=None):
    if cancel:
        if cancel.wait(seconds):
            raise Cancelled()
    else:
        time.sleep(seconds)


# ---------------------------------------------------------------- rsync

def link(runner, peer, port=None):
    """The ssh command, without an address, that logs in to peer when it is typed on runner."""
    cmd = ["ssh", "-p", str(port or (peer.port if runner.local else peer.peer_port)), "-o", "BatchMode=yes",
           "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "LogLevel=ERROR"]
    if option("ssh_cipher"):
        cmd += ["-c", option("ssh_cipher")]
    if runner.local:
        return cmd + (["-i", peer.key] if peer.key else [])
    # The key file lives on this machine; a remote runner uses its own key or the forwarded agent.
    # It does not have to know peer's host key either: Freightarr passes on the one it trusts.
    if key := peer.host_key():
        alias = "freightarr-" + re.sub(r"\W", "-", peer.name)
        cmd += ["-o", f"HostKeyAlias={alias}", "-o", f"KnownHostsCommand=/bin/echo {alias} {key[0]} {key[1]}"]
    return cmd


def address(runner, peer):
    return peer.ssh if runner.local else peer.peer_ssh


def quoted(cmd):
    """Join a command for rsync -e and rclone, which only understand double quotes."""
    return " ".join(f'"{x}"' if " " in x else x for x in cmd)


def direct(method, src, dst):
    """True if this transfer needs src to log in to dst (rather than this machine doing it)."""
    return not (src is dst or src.local or dst.local or METHODS[method].get("relay") or method in ("mount", "rsync-daemon"))


def transfer_problem(codes, tail, src, dst):
    text = "\n".join(tail)
    if "Permission denied (" in text:
        return (f"{src.name} could not log in to {dst.name}. Load your key with ssh-add before starting Freightarr, or put "
                f"{src.name}’s own public key on {dst.name}.")
    if "Host key verification failed" in text:
        return f"{src.name} does not trust {dst.name}’s host key. Test both servers under Settings."
    if "nownhostscommand" in text.lower():
        return f"{src.name} has an SSH version older than 8.5. Update it, or use a method that goes through Freightarr."
    if "remote port forwarding failed" in text:
        return f"{src.name}’s SSH server does not allow tunnels (AllowTcpForwarding)."
    if m := re.search(r"(\w+): (?:command )?not found|(\w+)\W?: No such file or directory\s*$", text) if 127 in codes else None:
        return f"{m[1] or m[2]} is missing on one of the servers. Install it, or pick another transfer method."
    if "unknown flag" in text or "sftp_ssh" in text and "unknown" in text:
        return f"rclone on {src.name} is too old. Version 1.64 or newer is needed."
    if "error receiving version packet" in text or "subsystem request failed" in text or text.strip() == "scp: Connection closed":
        return f"{dst.name} or {src.name} does not offer SFTP. Enable “Subsystem sftp” in its sshd_config, or pick another method."
    if "No space left" in text:
        return f"{dst.name} ran out of disk space."
    if re.search(r"Connection refused|timed out|No route to host", text):
        return f"{src.name} could not reach {dst.name}: {[t for t in tail if t.strip()][0]}"
    lines = [t for t in tail if t.strip()]
    return f"The copy stopped with code {max(codes, key=abs)}: {lines[-1] if lines else 'no message'}"


DAEMON = """
umask 077; d=$(mktemp -d) || exit 1; trap 'rm -rf "$d"' EXIT
printf 'freightarr:%s\\n' "$1" > "$d/secret"
{ printf 'pid file = %s/pid\\n' "$d"; [ "$(id -u)" = 0 ] && printf 'uid = 0\\ngid = 0\\nuse chroot = yes\\n' || printf 'use chroot = no\\n'
  printf '[in]\\npath = %s\\nread only = no\\nlist = no\\nmunge symlinks = no\\nauth users = freightarr\\nsecrets file = %s/secret\\ntimeout = 900\\n' "$3" "$d"
} > "$d/conf"
umask 022; echo FREIGHTARR-READY; rsync --daemon --no-detach --config="$d/conf" --port="$2" --log-file=/dev/stderr
"""

MANIFEST = """
cd "$1" || exit 1
find "$2" -type l -printf 'link  %p\\0'
if [ -z "$3" ]; then find "$2" -name .freightarr-partial -prune -o -type f -printf '%s  %p\\0'
else find "$2" -name .freightarr-partial -prune -o -type f -print0 | xargs -0 -r "$3" -z --; fi
"""

PROGRESS = re.compile(r"^\s*([\d.,]+)\s+(\d+)%\s+(\S+/s)\s+(\d+:\d\d:\d\d)")


# ---------------------------------------------------------------- transfers

class Jobs:
    def __init__(self):
        self.file = STATE / "jobs.json"
        self.lock = threading.RLock()
        self.wake = threading.Condition(self.lock)
        self.cancel = {}
        self.procs = {}     # job id: its running processes
        try:
            self.jobs = json.loads(self.file.read_text())
        except (OSError, ValueError):
            self.jobs = []
        for j in self.jobs:
            if j["state"] == "running":
                j.update(state="failed", error="Freightarr stopped during this transfer. Retry picks up where it left off.")
        for j in self.jobs:
            self.cancel[j["id"]] = threading.Event()

    def save(self):
        with self.lock:
            tmp = self.file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.jobs[-300:]))
            tmp.replace(self.file)

    def add(self, **job):
        with self.wake:
            for j in self.jobs:
                if j["state"] in ("queued", "running") and all(j.get(k) == job.get(k) for k in ("kind", "from", "item", "path")):
                    raise Problem(f"{job['title']} is already queued.")
            job.update(id=uuid.uuid4().hex[:12], state="queued", step="Waiting", percent=0, speed="", eta="",
                       error="", result="", log=[], created=time.time(), finished=None, attempt=0)
            self.jobs.append(job)
            self.cancel[job["id"]] = threading.Event()
            self.save()
            self.wake.notify_all()

    def get(self, id_):
        for j in self.jobs:
            if j["id"] == id_:
                return j
        raise Problem("That transfer no longer exists.")

    def stop(self, id_):
        with self.wake:
            j = self.get(id_)
            if j["state"] == "queued":
                j.update(state="cancelled", finished=time.time())
            elif j["state"] == "running":
                if j["step"] == "Replacing the file":
                    raise Problem("The file is being replaced right now, so this can’t be cancelled.")
                if j["step"] == "Removing the original":
                    raise Problem("The copy is complete and the original is being removed, so this can’t be cancelled.")
                self.cancel[id_].set()
                self.kill(id_)
            self.save()

    def retry(self, id_):
        with self.wake:
            j = self.get(id_)
            if j["state"] not in ("failed", "cancelled"):
                raise Problem("Only failed or cancelled transfers can be retried.")
            j.update(state="queued", step="Waiting", error="", result="", percent=0, finished=None, attempt=j["attempt"] + 1)
            self.cancel[id_] = threading.Event()
            self.save()
            self.wake.notify_all()

    def clear(self):
        """Empty the history. Failed transfers stay in the queue until they are retried or removed."""
        with self.lock:
            self.jobs = [j for j in self.jobs if j["state"] != "done"]
            self.save()

    def remove(self, id_):
        with self.lock:
            if self.get(id_)["state"] in ("queued", "running"):
                raise Problem("Cancel this transfer before removing it.")
            self.jobs = [j for j in self.jobs if j["id"] != id_]
            self.save()

    def kill(self, id_=None):
        with self.lock:
            for key, procs in self.procs.items():
                if id_ in (None, key):
                    for p in procs:
                        kill(p)

    # -- worker

    @staticmethod
    def media(job):
        return job["kind"] in ("scan", "crop")

    def next(self, media):
        """The next job for a worker. Scans and crops have a worker of their own, so they never hold up transfers."""
        running = [j for j in self.jobs if j["state"] == "running"]
        if not media and sum(not self.media(j) for j in running) >= max(1, min(int(option("simultaneous")), MAX_SIMULTANEOUS)):
            return None
        for j in self.jobs:
            if j["state"] == "queued" and self.media(j) == media:
                # Never crop a title while it is being moved, or the other way round.
                if not any(x.get("item") is not None and (x["from"], x.get("item")) == (j["from"], j.get("item")) for x in running):
                    return j

    def work(self, media=False):
        while True:
            with self.wake:
                while not (job := self.next(media)):
                    self.wake.wait()
                job["state"] = "running"
                self.save()
            try:
                {"title": self.title, "files": self.path, "scan": BARS.scan, "crop": BARS.crop}[job["kind"]](job)
                job.update(state="done", step="Done", percent=100)
            except Cancelled:
                job.update(state="cancelled")
                self.note(job, "Cancelled. The original is untouched.")
            except Problem as e:
                job.update(state="failed", error=str(e))
                self.note(job, str(e))
            except Exception as e:
                job.update(state="failed", error=f"Unexpected error: {type(e).__name__}: {e}")
                self.note(job, job["error"])
            job.update(finished=time.time(), speed="", eta="")
            self.save()
            with self.wake:
                self.wake.notify_all()

    def step(self, job, text):
        if self.cancel[job["id"]].is_set():
            raise Cancelled()
        job["step"] = text
        self.note(job, text)
        self.save()

    @staticmethod
    def note(job, text):
        job["log"] = (job["log"] + [f"{time.strftime('%H:%M:%S')}  {text}"])[-200:]

    # -- running commands

    def spawn(self, job, argv, **kw):
        p = subprocess.Popen(argv, start_new_session=True, **kw)
        with self.lock:
            self.procs.setdefault(job["id"], []).append(p)
        if self.cancelled(job):
            kill(p)
        return p

    def cancelled(self, job):
        return job["id"] in self.cancel and self.cancel[job["id"]].is_set()

    def drop(self, job, procs):
        with self.lock:
            self.procs[job["id"]] = [p for p in self.procs.get(job["id"], []) if p not in procs]
            if not self.procs[job["id"]]:
                del self.procs[job["id"]]

    def pipeline(self, job, argvs, src, dst, secret=None, explain=None):
        """Run commands joined by pipes, follow what they print, and raise if any of them fails."""
        self.note(job, " | ".join(shlex.join(a) for a in argvs).replace(secret or "\0", "******"))
        read, write = os.pipe()
        procs, feed, tail, buf = [], subprocess.DEVNULL, collections.deque(maxlen=15), ""
        try:
            for n, argv in enumerate(argvs):
                last = n == len(argvs) - 1
                try:
                    p = self.spawn(job, argv, stdin=feed, stdout=write if last else subprocess.PIPE, stderr=write)
                except FileNotFoundError:
                    raise Problem(f"{argv[0]} is not installed on the machine running Freightarr.")
                if feed is not subprocess.DEVNULL:
                    feed.close()
                feed = p.stdout
                procs.append(p)
            os.close(write)
            write = None
            while chunk := os.read(read, 65536):
                *lines, buf = re.split(r"[\r\n]+", buf + chunk.decode(errors="replace"))
                for line in lines:
                    if m := PROGRESS.match(line):
                        job.update(percent=int(m[2]), speed=m[3], eta=m[4])
                    elif explain and (m := re.match(r"(\w+)=\s*(\S*)", line)):  # ffmpeg -progress
                        if m[1] == "out_time_us" and m[2].isdigit():
                            job["percent"] = min(99, int(int(m[2]) / 1e4 / job["duration"]))
                        elif m[1] == "speed" and m[2] != "N/A":
                            job["speed"] = m[2]
                    elif line.strip():
                        tail.append(line.strip())
            tail.append(buf.strip())
            codes = [p.wait() for p in procs]
        finally:
            os.close(read)
            if write is not None:
                os.close(write)
                for p in procs:
                    kill(p)
            self.drop(job, procs)
        if self.cancelled(job):
            raise Cancelled()
        if any(codes):
            for line in filter(None, tail):
                self.note(job, line)
            raise Problem((explain or transfer_problem)(codes, list(tail), src, dst))

    # -- the copy itself. src_path ends in "/" when only the folder's contents should travel.

    def copy(self, job, src, dst, src_path, dst_path):
        method = job.get("method") or option("method")
        if method not in METHODS:
            raise Problem(f"Unknown transfer method “{method}”.")
        name = "" if src_path.endswith("/") else posixpath.basename(src_path)
        folder = dst_path.rstrip("/")
        target = posixpath.join(folder, name) if name else folder
        dst.run(["mkdir", "-p", "--", folder])
        if src is dst:
            method = "rsync"
            if option("hardlinks") and self.hardlink(job, src, src_path, folder):
                return
        self.note(job, f"Method: {METHODS[method]['name']}")
        if method in ("rsync", "rsync-daemon", "rsync-relay", "mount"):
            getattr(self, "via_" + method.replace("-", "_"))(job, src, dst, src_path, folder + "/")
        else:
            done = threading.Event()
            before = dst.size(target) if dst.exists(target) else 0
            threading.Thread(target=self.watch, args=(job, dst, target, before, done), daemon=True).start()
            try:
                {"rclone": self.via_rclone, "scp": self.via_scp}.get(method, self.via_tar)(job, src, dst, src_path, folder)
            finally:
                done.set()
        if method not in ("rsync", "rsync-daemon", "rsync-relay"):
            self.permissions(dst, target)
        job["percent"] = 100

    def watch(self, job, dst, target, before, done):
        """Progress for tools that don't report any: look at how much has arrived."""
        last, then = 0, time.time()
        while not done.wait(2):
            try:
                got = max(dst.size(target) - before, 0)
            except (Problem, ValueError, IndexError):
                continue
            now = time.time()
            speed, last, then = max(got - last, 0) / (now - then), got, now
            if done.is_set() or not job.get("size"):
                continue
            left = int(max(job["size"] - got, 0) / speed) if speed else 0
            job.update(percent=min(99, int(100 * got / job["size"])), speed=f"{speed / 1e6:.2f}MB/s",
                       eta=f"{left // 3600}:{left // 60 % 60:02}:{left % 60:02}" if speed else "")

    @staticmethod
    def permissions(dst, target):
        if dst.chown:
            dst.run(["chown", "-Rh", "--", dst.chown, target], timeout=1800)
        for part in filter(None, dst.chmod.split(",")):
            kinds = {"D": ["-type", "d"], "F": ["-type", "f"]}.get(part[0], ["!", "-type", "l"])
            dst.run(["find", target, *kinds, "-exec", "chmod", part.lstrip("DF"), "{}", "+"], timeout=1800)

    def hardlink(self, job, server, src_path, folder):
        """On one server, link instead of copying. Falls back to a copy across file systems."""
        code, _ = server.run(["cp", "-al", "--", src_path + "." if src_path.endswith("/") else src_path, folder + "/"], check=False)
        self.note(job, "Hardlinked, no data copied." if not code else "Hardlinking was not possible, copying instead.")
        return not code

    def rsync_options(self, job, dst, owner=True):
        opts = ["rsync", "-s", "-rlt", "--partial-dir=.freightarr-partial", "--no-inc-recursive", "--info=progress2,name0", "--outbuf=L"]
        if job.get("mismatch"):
            opts.append("-c")  # same size and date but different contents: compare by checksum this time
        if owner and dst.chmod:
            opts += ["-p", f"--chmod={dst.chmod}"]
        if owner and dst.chown:
            opts += ["-og", f"--chown={dst.chown}"]
        if limit := limit_mib():
            opts.append(f"--bwlimit={limit * 1024:.0f}")
        return opts

    def via_rsync(self, job, src, dst, src_path, dst_path):
        opts = self.rsync_options(job, dst)
        if src is dst:
            cmd = src.argv([*opts, src_path, dst_path], True, True)
        elif dst.local:
            cmd = [*opts, "-e", quoted(link(dst, src)), f"{src.ssh}:{src_path}", dst_path]
        else:
            cmd = src.argv([*opts, "-e", quoted(link(src, dst)), src_path, f"{address(src, dst)}:{dst_path}"], True, True)
        self.pipeline(job, [cmd], src, dst)

    def via_rsync_relay(self, job, src, dst, src_path, dst_path):
        if src.local or dst.local:
            return self.via_rsync(job, src, dst, src_path, dst_path)
        c, port = dst.resolve(), random.randint(20000, 40000)
        tunnel = ["-o", "ExitOnForwardFailure=yes", "-R", f"127.0.0.1:{port}:{c['hostname']}:{c['port']}"]
        cmd = [*self.rsync_options(job, dst), "-e", quoted(link(src, dst, port)), src_path, f"{c['user']}@127.0.0.1:{dst_path}"]
        self.pipeline(job, [src.argv(cmd, True, True, tunnel)], src, dst)

    def via_rsync_daemon(self, job, src, dst, src_path, dst_path):
        password, first = secrets.token_hex(20), int(option("daemon_port"))
        if dst.local:  # the address src knows this machine by
            host = src.run(["sh", "-c", "echo $SSH_CONNECTION"])[1].split()[0]
        elif src.local:
            host = dst.resolve()["hostname"]
        else:
            host = dst.peer_ssh.rpartition("@")[2]
        for port in range(first, first + MAX_SIMULTANEOUS):  # one port for each transfer that can run at once
            daemon = self.spawn(job, dst.argv(["bash", "-c", DAEMON, "freightarr", password, str(port), dst_path], True, True),
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                seen = bytearray()
                while b"FREIGHTARR-READY" not in seen and (chunk := os.read(daemon.stdout.fileno(), 4096)):
                    seen += chunk
                # Keep reading, so that its log never fills the pipe
                threading.Thread(target=lambda out=daemon.stdout, to=seen: to.extend(out.read()), daemon=True).start()
                time.sleep(1)
                if daemon.poll() is None:
                    cmd = ["env", f"RSYNC_PASSWORD={password}", *self.rsync_options(job, dst), "--contimeout=10", src_path,
                           f"rsync://freightarr@{host}:{port}/in/"]
                    return self.pipeline(job, [src.argv(cmd, True, True)], src, dst, secret=password)
                if self.cancelled(job):
                    raise Cancelled()
                self.note(job, f"Port {port} did not work on {dst.name}, trying the next one.")
            finally:
                kill(daemon)
                try:
                    daemon.wait(10)
                except subprocess.TimeoutExpired:
                    daemon.kill()
                self.drop(job, [daemon])
        lines = seen.decode(errors="replace").replace("FREIGHTARR-READY", "").strip().splitlines()
        raise Problem(f"The rsync daemon did not start on {dst.name}: {lines[-1] if lines else 'no reason given'}")

    def via_mount(self, job, src, dst, src_path, dst_path):
        tail = "/" if src_path.endswith("/") else ""
        if there := src.mounted(dst, dst_path.rstrip("/")):
            runner, a, b, probe = src, src_path, there + "/", there
        elif here := dst.mounted(src, src_path.rstrip("/")):
            runner, a, b, probe = dst, here + tail, dst_path, here
        else:
            raise Problem(f"Neither server has a share for this folder. Add it under Settings, Servers, {src.name}, Mounted shares.")
        # The folder was just created or checked over SSH, so if it can't be seen here the share is not mounted.
        if not runner.exists(probe):
            raise Problem(f"{probe} is not there on {runner.name}. The share is not mounted, or its path is wrong.")
        self.pipeline(job, [runner.argv([*self.rsync_options(job, dst, owner=False), "-W", "--omit-dir-times", a, b], True, True)], src, dst)

    def via_tar(self, job, src, dst, src_path, folder):
        if src_path.endswith("/"):
            pack = ["tar", "-C", src_path, "-cf", "-", "."]
        else:
            pack = ["tar", "-C", posixpath.dirname(src_path), "-cf", "-", "./" + posixpath.basename(src_path)]
        unpack = ["tar", "-C", folder, "--no-same-owner", "--no-same-permissions", "-xf", "-"]
        if direct(job.get("method") or option("method"), src, dst):
            line = shlex.join(pack) + " | " + shlex.join([*link(src, dst), address(src, dst), shlex.join(unpack)])
            self.pipeline(job, [src.argv(["bash", "-o", "pipefail", "-c", line], True, True)], src, dst)
        else:
            self.pipeline(job, [src.argv(pack, True), dst.argv(unpack, True)], src, dst)

    def via_scp(self, job, src, dst, src_path, folder):
        runner = dst if dst.local else src
        peer = src if dst.local else dst
        ssh = link(runner, peer)
        cmd = ["scp", "-s", "-r", "-p", "-q", "-P", ssh[2], *ssh[3:]]
        if limit := limit_mib():
            cmd += ["-l", str(int(limit * 8192))]
        what = src_path + "." if src_path.endswith("/") else src_path
        if dst.local:  # scp expands wildcards in remote names, and release names are full of brackets
            cmd += [f"{src.ssh}:" + re.sub(r"([\\\[\]*?])", r"\\\1", what), folder + "/"]
        else:
            cmd += [what, f"{address(src, dst)}:{folder}/"]
        self.pipeline(job, [runner.argv(cmd, True, True)], src, dst)

    def via_rclone(self, job, src, dst, src_path, folder):
        runner = dst if dst.local else src
        peer = src if dst.local else dst
        if not src_path.endswith("/") and src.test("-d", src_path):
            folder = posixpath.join(folder, posixpath.basename(src_path))
        a, b = (":sftp:" + src_path, folder) if dst.local else (src_path, ":sftp:" + folder)
        cmd = ["env", "RCLONE_SFTP_SSH=" + quoted([*link(runner, peer), address(runner, peer)]), "RCLONE_SFTP_SHELL_TYPE=unix",
               "rclone", "copy", "--copy-links", "--create-empty-src-dirs", "--ignore-checksum", "--inplace", "--stats=0",
               f"--transfers={int(option('rclone_transfers'))}", "--retries=1"]
        if job.get("mismatch"):
            cmd.append("--ignore-times")
        if limit := limit_mib():
            cmd.append(f"--bwlimit={limit:g}M")
        self.pipeline(job, [runner.argv([*cmd, a, b], True, True)], src, dst)

    # -- verification, the same for every method

    def manifest(self, job, server, folder, name):
        """Read every file on one server and return {relative path: checksum}."""
        cmd = server.argv(["bash", "-o", "pipefail", "-c", MANIFEST, "freightarr", folder, name, HASHES[option("verify")] or ""], True)
        p = self.spawn(job, cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        self.drop(job, [p])
        if self.cancelled(job):
            raise Cancelled()
        if p.returncode:
            raise Problem(f"Could not read every file back on {server.name}: {(err.decode(errors='replace').splitlines() or ['no reason given'])[-1]}")
        return dict(reversed(x.split(b"  ", 1)) for x in out.split(b"\0") if x)

    def verify(self, job, src, dst, src_path, dst_path):
        name = "." if src_path.endswith("/") else "./" + posixpath.basename(src_path)
        a = src_path if name == "." else posixpath.dirname(src_path)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            one, two = pool.submit(self.manifest, job, src, a, name), pool.submit(self.manifest, job, dst, dst_path, name)
            want, have = one.result(), two.result()
        # Some tools copy what a link points to; that is fine as long as something is there.
        bad = sorted(p for p, h in want.items() if (p not in have if h == b"link" else have.get(p) != h))
        job["mismatch"] = bool(bad)
        if bad:
            raise Problem(f"{len(bad)} file(s) differ between the servers, starting with {bad[0].decode(errors='replace')[2:]}. "
                          "The original was kept. Retry to copy them again.")
        self.note(job, f"{len(want)} file(s) match.")

    def transfer(self, job, src, dst, src_path, dst_path, dst_parent, dst_target):
        """Check, copy and verify. src_path/dst_path are rsync arguments, dst_target is what will exist after."""
        plain = src_path.rstrip("/")
        if not src.exists(plain):
            raise Problem(f"{plain} does not exist on {src.name}. If the app runs in a container, check its “paths” mapping.")
        if not dst.test("-d", dst_parent):
            raise Problem(f"{dst_parent} does not exist on {dst.name}. Check that the disk is mounted.")
        if src is dst and (dst_target + "/").startswith(plain + "/"):
            raise Problem("The destination is the original folder, or inside it.")
        there = 0
        if dst.exists(dst_target):
            occupied = not dst.test("-d", dst_target) or dst.run(["find", dst_target, "-mindepth", "1", "-print", "-quit"])[1]
            if occupied and not job["attempt"]:
                raise Problem(f"{dst_target} already exists on {dst.name}. Retry to merge into it; "
                              "files with the same name will be replaced.")
            there = dst.size(dst_target)
        size = src.size(plain)
        job["size"] = size
        free = dst.free(dst_parent)
        if max(size - there, 0) + GIB // 2 > free:
            raise Problem(f"Not enough space: {size / GIB:.1f} GiB to copy, {free / GIB:.1f} GiB free on {dst.name}.")
        self.step(job, "Copying")
        self.copy(job, src, dst, src_path, dst_path)
        if job["mode"] == "move" or option("verify_copies"):
            self.step(job, "Comparing checksums" if HASHES[option("verify")] else "Comparing file sizes")
            self.verify(job, src, dst, src_path, dst_path)

    def path(self, job):
        src, dst = server_for(job["from"]), server_for(job["to"])
        self.step(job, "Checking both servers")
        path, folder = clean(job["path"]), clean(job["dest"])
        if not src.within_browse(path, strict=True) or not dst.within_browse(folder):
            raise Problem("Both ends must be inside the folders listed under “browse”.")
        target = posixpath.join(folder, posixpath.basename(path))
        self.transfer(job, src, dst, path, folder + "/", folder, target)
        if job["mode"] == "move":
            self.step(job, "Removing the original")
            src.run(["rm", "-rf", "--", path], timeout=1800)

    def title(self, job):
        a, b = app_for(job["from"]), app_for(job["to"])
        cancel = self.cancel[job["id"]]
        self.step(job, "Checking both servers")
        item = a.item(job["item"])
        count = a.files(item)
        there = b.find(item[a.ref])
        if there and b.files(there) and not job["attempt"]:
            raise Problem(f"{b.id} already has files for this title. Delete one side first, or retry to merge into it.")
        root = clean(there["path"]) if there else clean(posixpath.join(job["root"], posixpath.basename(clean(item["path"]))))
        if count:
            src_path, dst_path = a.host_path(item["path"]), b.host_path(root)
            self.transfer(job, a.server, b.server, src_path + "/", dst_path + "/", posixpath.dirname(dst_path), dst_path)
        else:
            self.note(job, "No files to copy.")

        if there:
            new = there["id"]
        else:
            self.step(job, f"Adding to {b.id}")
            new = b.add(item[a.ref], job["profile"], item["monitored"], path=root, like=item)["id"]
        if count:
            self.step(job, f"Waiting for {b.id} to import the files")
            b.refresh([new], wait=True, cancel=cancel)
            deadline, wait = time.time() + IMPORT_TIMEOUT, 3
            while (seen := b.files(b.item(new))) < count:
                if time.time() > deadline:
                    raise Problem(f"{b.id} recognised {seen} of {count} files. The original was kept. "
                                  f"Check {root} in {b.id}, then retry.")
                pause(wait, cancel)
                wait = min(wait * 2, 60)
                b.rescan(new, cancel)
        if job["mode"] == "move":
            self.step(job, "Removing the original")
            a.delete(item["id"], files=True)


def kill(p):
    try:
        os.killpg(p.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass


# ---------------------------------------------------------------- black bars

SAMPLES = 40            # places in a film to look at
BLACK = 24 / 255        # a fraction, because ffmpeg does not scale whole numbers up for 10-bit video
KEPT = ".freightarr-originals"
OLD_KEPT = ".ferryarr-originals"    # from before the app was renamed
CONTAINERS = {".mkv": "matroska", ".mp4": "mp4", ".m4v": "mp4"}
ENCODERS = {
    "x265": ["-c:v:{n}", "libx265", "-preset", "medium", "-crf", "{q}", "-x265-params", "log-level=error"],
    "x264": ["-c:v:{n}", "libx264", "-preset", "slow", "-crf", "{q}"],
    "nvenc": ["-c:v:{n}", "hevc_nvenc", "-preset", "p6", "-rc", "vbr", "-cq", "{q}", "-b:v", "0"],
}
BARS_DEFAULTS = dict(method="lossless", encoder="x265", quality=18, keep=True, shape="any", skip_image_subs=False)

# Decoding only key frames at many places is quick, and catches films where some scenes fill the frame.
DETECT = """
f=$1; i=$2; s=$3; v=$4; shift 4
for t in "$@"; do
  "$f" -hide_banner -nostdin -noaccurate_seek -skip_frame nokey -ss "$t" -i "$i" -t 8 -map "0:$s" -vf "$v" -f null - 2>&1 | grep -o 'crop=[-0-9:]*' | tail -n 1
  echo done
done
"""

SWAP = """
new=$1; old=$2; want=$3; keep=$4
[ "$(stat -c %s -- "$old")" = "$want" ] || { echo "The file changed while Freightarr was working on it." >&2; exit 1; }
chown --reference="$old" -- "$new" 2>/dev/null; chmod --reference="$old" -- "$new"
if [ -z "$keep" ]; then exec mv -f -- "$new" "$old"; fi
[ ! -e "$keep" ] || { echo "An earlier original is already kept at $keep." >&2; exit 1; }
mkdir -p -- "$(dirname -- "$keep")" && mv -- "$old" "$keep" || exit 1
mv -- "$new" "$old" || { mv -- "$keep" "$old"; exit 1; }
"""


class Bars:
    """Finds black bars that are part of the picture, and removes them."""

    def __init__(self, jobs):
        self.jobs = jobs
        self.file = STATE / "bars.json"
        self.lock = threading.RLock()
        try:
            self.seen = json.loads(self.file.read_text())   # "client|path": what is known about that file
        except (OSError, ValueError):
            self.seen = {}

    def put(self, at, **entry):
        with self.lock:
            self.seen[at] = {**entry, "key": at}
            self.save()

    def save(self):
        with self.lock:
            tmp = self.file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.seen))
            tmp.replace(self.file)

    def get(self, key):
        if key not in self.seen:
            raise Problem("That file is not in the list any more. Scan again.")
        return self.seen[key]

    # -- looking

    def capture(self, job, server, cmd, explain="Could not read the file"):
        p = self.jobs.spawn(job, server.argv(cmd, True), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out, err = p.communicate()
        self.jobs.drop(job, [p])
        if self.jobs.cancelled(job):
            raise Cancelled()
        if p.returncode == 127:
            raise Problem(f"ffmpeg is not installed on {server.name}. Install it, or set its folder under Settings, Servers.")
        if p.returncode == 255 and not server.local:
            raise Problem(f"SSH to {server.name} failed: {ssh_hint(err.decode(errors='replace').strip())}")
        if p.returncode:
            raise Problem(f"{explain}: {(err.decode(errors='replace').strip().splitlines() or ['no reason given'])[-1]}")
        return out.decode(errors="replace")

    def probe(self, job, server, path, *more):
        d = json.loads(self.capture(job, server, [server.tool("ffprobe"), "-v", "error", *more, "-show_streams", "-show_format", "-of", "json", path]))
        videos = [s for s in d.get("streams", []) if s["codec_type"] == "video"]
        main = next(((n, s) for n, s in enumerate(videos) if not s.get("disposition", {}).get("attached_pic")), None)
        return d, main

    def examine(self, job, server, path):
        """Measure the bars of one file. Never changes anything."""
        d, main = self.probe(job, server, path)
        if not main:
            return {"status": "skipped", "reason": "It has no video"}
        n, v = main
        w, h, length = v["width"], v["height"], float(d["format"].get("duration") or 0)
        side = {x.get("side_data_type", "") for x in v.get("side_data_list", [])}
        found = {"width": w, "height": h, "codec": v["codec_name"], "dolby": any("DOVI" in x or "Dolby" in x for x in side),
                 "hdr": v.get("color_transfer") in ("smpte2084", "arib-std-b67"), "deep": "10" in v.get("pix_fmt", ""),
                 "image_subs": any(s.get("codec_name") in ("hdmv_pgs_subtitle", "dvd_subtitle", "dvb_subtitle") for s in d["streams"])}
        if not length:
            return {**found, "status": "skipped", "reason": "Its length is unknown"}
        times = [f"{length * (.03 + .94 * (i + .5) / SAMPLES):.2f}" for i in range(SAMPLES)]
        out = self.capture(job, server, ["bash", "-c", DETECT, "freightarr", server.tool("ffmpeg"), path, str(v["index"]),
                                         f"cropdetect=limit={BLACK:.4f}:round=2:skip=0:reset=0", *times])
        pictures = [tuple(map(int, m)) for m in re.findall(r"crop=(-?\d+):(-?\d+):(-?\d+):(-?\d+)", out)]
        pictures = [p for p in pictures if p[0] > 0 and p[1] > 0]  # an entirely black frame gives a negative size
        if len(pictures) < SAMPLES // 5:
            return {**found, "status": "skipped", "reason": "Too dark to judge"}
        # Only what is black in every sample counts, so nothing visible is ever cut off.
        step = 2 if v.get("field_order", "progressive") in ("progressive", "unknown") else 4
        left, top = min(p[2] for p in pictures) // 2 * 2, min(p[3] for p in pictures) // step * step
        right, bottom = min(w - p[0] - p[2] for p in pictures) // 2 * 2, min(h - p[1] - p[3] for p in pictures) // step * step
        usual = sorted(h - p[1] for p in pictures)[len(pictures) // 2]
        if left + right < w * .02:
            left = right = 0
        if top + bottom < h * .02:
            top = bottom = 0
        if not (left + right + top + bottom):
            return {**found, "status": "clean", "reason": "Some scenes fill the whole frame" if usual > h * .06 else ""}
        num, _, den = v.get("sample_aspect_ratio", "1:1").partition(":")
        pixel = int(num) / int(den) if den and int(num) and int(den) else 1
        return {**found, "status": "bars", "reason": "", "crop": [left, right, top, bottom],
                "ratio": round((w - left - right) * pixel / (h - top - bottom), 2)}

    @staticmethod
    def method(found, opts, path):
        """How to crop this file with these options: (method, None) or (None, why not)."""
        if posixpath.splitext(path)[1].lower() not in CONTAINERS:
            return None, "Only MKV and MP4 files can be changed"
        if found["dolby"]:
            return None, "Dolby Vision, which cropping would break"
        if opts["shape"] == "wide" and found["ratio"] < 2.2:
            return None, f"The rule only wants wide films, and this one is {found['ratio']}:1"
        if opts["skip_image_subs"] and found["image_subs"]:
            return None, "It has picture-based subtitles"
        # Players built on ffmpeg round a crop on the left down to 64 pixels, which would shift the picture.
        sides = found["crop"][0] % 64
        if opts["method"] != "reencode" and found["codec"] in ("h264", "hevc") and not sides:
            return "lossless", None
        if opts["method"] == "lossless":
            if sides:
                return None, "Bars at the sides can only be removed by re-encoding here"
            return None, f"{found['codec'].upper()} can only be cropped by re-encoding"
        if found["hdr"]:
            return None, "HDR, which re-encoding would damage"
        return "reencode", None

    def media(self, app):
        """Every file of a client: (path as the client sees it, size, title, item id, date added)."""
        for i in app.items():
            if not app.files(i):
                continue
            if app.tv:
                for f in app.call("GET", "episodefile", seriesId=i["id"]):
                    yield f["path"], f["size"], f"{i['title']}, {posixpath.basename(f['path'])}", i["id"], f.get("dateAdded", "")
            elif f := i.get("movieFile"):
                yield f.get("path") or posixpath.join(i["path"], f["relativePath"]), f["size"], i["title"], i["id"], f.get("dateAdded", "")

    def scan(self, job):
        app = app_for(job["from"])
        self.jobs.step(job, "Reading the library")
        files = [f for f in self.media(app) if not job.get("only") or f[0] in job["only"]]
        keys = {f"{app.id}|{f[0]}" for f in files}
        if not job.get("only"):
            with self.lock:  # forget files that are gone
                self.seen = {k: v for k, v in self.seen.items() if k in keys or not k.startswith(app.id + "|")}
        rule = next((r for r in CONFIG.get("rule", []) if r["id"] == job.get("rule")), None)
        self.jobs.step(job, "Looking for black bars")
        found = 0
        for n, (path, size, title, item, _) in enumerate(files):
            if self.jobs.cancelled(job):
                raise Cancelled()
            key, old = f"{app.id}|{path}", self.seen.get(f"{app.id}|{path}")
            if not (old and old["size"] == size and old["status"] != "failed"):
                entry = dict(app=app.id, path=path, size=size, title=title, item=item)
                try:
                    host = app.host_path(path)
                    entry |= self.examine(job, app.server, host)
                    if entry["status"] == "bars" and (why := self.method(entry, {**BARS_DEFAULTS, "method": "auto"}, path)[1]):
                        entry |= {"status": "skipped", "reason": why}
                    for name in (KEPT, OLD_KEPT):
                        kept = posixpath.join(posixpath.dirname(host), name, posixpath.basename(host))
                        if app.server.exists(kept):
                            entry |= {"status": "done", "original": kept, "reason": ""}
                except Problem as e:
                    if "not installed" in str(e) or str(e).startswith("SSH to"):
                        raise
                    entry |= {"status": "failed", "reason": str(e)}
                self.put(key, **entry)
                if entry["status"] == "bars":
                    found += 1
                    if rule:
                        self.queue([key], rule)
            job["percent"] = int(100 * (n + 1) / len(files))
        job["result"] = f"{plural(found, 'file')} with black bars, out of {len(files)} checked"

    def queue(self, keys, options):
        opts = {k: options.get(k, d) for k, d in BARS_DEFAULTS.items()}
        for key in keys:
            e = self.get(key)
            self.jobs.add(kind="crop", mode="crop", title=e["title"], size=e["size"], item=e["item"], path=e["path"], options=opts,
                          **{"from": e["app"], "to": e["app"]})

    # -- removing

    def crop(self, job):
        app, opts = app_for(job["from"]), job["options"]
        server, key, path = app.server, f"{app.id}|{job['path']}", app.host_path(job["path"])
        self.jobs.step(job, "Looking for black bars")
        size = int(self.capture(job, server, ["stat", "-c", "%s", "--", path]))
        base = dict(app=app.id, path=job["path"], size=size, title=job["title"], item=job["item"])
        found = self.examine(job, server, path)
        method, why = self.method(found, opts, path) if found["status"] == "bars" else (None, found["reason"] or "No black bars")
        if not method:
            self.put(key, **{**base, **found, "status": "clean" if found["status"] == "clean" else "skipped", "reason": why})
            job["result"] = why
            return
        self.put(key, **base, **found)
        left, right, top, bottom = found["crop"]
        width, height = found["width"] - left - right, found["height"] - top - bottom
        folder, ext = posixpath.dirname(path), posixpath.splitext(path)[1].lower()
        copies = 2 if method == "lossless" and ext != ".mkv" else 1
        if server.free(folder) < size * copies + GIB // 2:
            raise Problem(f"Not enough space on {server.name}: this needs {size * copies / GIB:.1f} GiB free while it works.")
        d, (n, v) = self.probe(job, server, path)
        job["duration"] = float(d["format"]["duration"])
        ffmpeg = ["env", "AV_LOG_FORCE_NOCOLOR=1", server.tool("ffmpeg"), "-v", "error", "-nostdin"]
        temp = posixpath.join(folder, f".freightarr-{job['id']}{ext}")
        half = posixpath.join(folder, f".freightarr-{job['id']}-1{ext}")
        box = f"crop={width}:{height}:{left}:{top}"
        progress = ["-nostats", "-progress", "pipe:1"]
        try:
            self.jobs.step(job, "Removing black bars")
            if method == "lossless":
                right, bottom = self.padding(job, server, path, v, [left, right, top, bottom], width, height)
                mark = f"{found['codec']}_metadata=crop_left={left}:crop_right={right}:crop_top={top}:crop_bottom={bottom}"
                streams = ["-map", "0", "-map", "-0:d", "-c", "copy"]
                first = [*ffmpeg, "-i", path, *streams, f"-bsf:v:{n}", mark]
                # The second ffmpeg reads the new size from the picture and writes it into the file header.
                if ext == ".mkv":
                    line = shlex.join([*first, "-f", "matroska", "-"]) + " | " + shlex.join(
                        [*ffmpeg, *progress, "-y", "-f", "matroska", "-i", "-", *streams, "-f", "matroska", temp])
                else:  # an MP4 loses its audio offset in a pipe, so it takes a real file in between
                    line = shlex.join([*first, *progress, "-y", "-f", "mp4", half]) + " && " + shlex.join(
                        [*ffmpeg, "-y", "-i", half, *streams, "-movflags", "+faststart", "-f", "mp4", temp])
                cmd = ["bash", "-o", "pipefail", "-c", line]
            else:
                enc = [x.format(n=n, q=int(opts["quality"])) for x in ENCODERS[opts["encoder"]]]
                fmt = ("p010le" if opts["encoder"] == "nvenc" else "yuv420p10le") if found["deep"] and opts["encoder"] != "x264" else "yuv420p"
                cmd = [*ffmpeg, *progress, "-y", "-i", path, "-map", "0", "-map", "-0:d", "-c", "copy", *enc, f"-pix_fmt:v:{n}", fmt,
                       f"-filter:v:{n}", box, "-f", CONTAINERS[ext], temp]
            self.jobs.pipeline(job, [server.argv(cmd, True, True)], server, server, explain=ffmpeg_problem)
            self.jobs.step(job, "Checking the result")
            self.compare(job, server, path, temp, d, v, width, height, box if method == "lossless" else None)
            kept = posixpath.join(folder, KEPT, posixpath.basename(path)) if opts["keep"] else ""
            new = int(self.capture(job, server, ["stat", "-c", "%s", "--", temp]))
            self.jobs.step(job, "Replacing the file")
            try:
                server.run(["bash", "-c", SWAP, "freightarr", temp, path, str(size), kept])
            except Problem as e:
                raise Problem(f"The original was not changed. {e}")
        finally:
            try:
                server.run(["rm", "-f", "--", temp, half], check=False)
            except Problem:
                pass
        self.put(key, **{**base, **found, "size": new, "status": "done", "how": method, "original": kept,
                         "reason": "", "before": size})
        job["result"] = (f"{found['width']}×{found['height']} is now {width}×{height}, "
                         + ("without quality loss" if method == "lossless" else "re-encoded") + (", original kept" if kept else ""))
        self.tell(job, app, job["item"])

    def tell(self, job, app, item):
        """Let Sonarr or Radarr notice the new file. The file is fine either way, so a failure here is only noted."""
        try:
            app.rescan(item, threading.Event())
        except Problem as e:
            if job:
                self.jobs.note(job, f"{app.id} could not be told to rescan: {e}")

    def padding(self, job, server, path, v, crop, width, height):
        """Coded pictures are padded to whole blocks. Try two seconds to see how much has to be added to the crop."""
        left, right, top, bottom = crop
        for _ in range(2):
            mark = f"{v['codec_name']}_metadata=crop_left={left}:crop_right={right}:crop_top={top}:crop_bottom={bottom}"
            line = shlex.join([server.tool("ffmpeg"), "-v", "error", "-nostdin", "-i", path, "-t", "2", "-map", f"0:{v['index']}", "-c", "copy",
                               "-bsf:v", mark, "-f", "matroska", "-"]) + " | " + shlex.join(
                [server.tool("ffprobe"), "-v", "error", "-show_entries", "stream=width,height", "-of", "csv=p=0", "-"])
            out = self.capture(job, server, ["bash", "-c", line], "Could not crop without re-encoding").strip().strip(",")
            try:
                w, h = map(int, out.split(",")[:2])
            except ValueError:
                raise Problem("Could not crop this file without re-encoding.")
            if (w, h) == (width, height):
                return right, bottom
            right, bottom = right + w - width, bottom + h - height
            if right < 0 or bottom < 0:
                break
        raise Problem("Could not crop this file without re-encoding.")

    def compare(self, job, server, path, temp, before, v, width, height, box):
        after, main = self.probe(job, server, temp)
        if not main or (main[1]["width"], main[1]["height"]) != (width, height):
            raise Problem("The result does not have the right picture size. The original was not changed.")
        count = lambda d: collections.Counter(s["codec_type"] for s in d["streams"] if s["codec_type"] != "data")
        if count(before) != count(after):
            raise Problem("Some audio or subtitle tracks are missing from the result. The original was not changed.")
        a, b = float(before["format"]["duration"]), float(after["format"].get("duration") or 0)
        if abs(a - b) > max(1, a * .001):
            raise Problem(f"The result is {b:.0f} seconds long instead of {a:.0f}. The original was not changed.")
        def offsets(d):  # when each audio track starts, compared to the picture
            video = next(float(s.get("start_time") or 0) for s in d["streams"] if s["codec_type"] == "video")
            return [float(s.get("start_time") or 0) - video for s in d["streams"] if s["codec_type"] == "audio"]
        slack = .012 if box else .045  # new video snaps to exact frame times, which can shift it by under a frame
        if any(abs(x - y) > slack for x, y in zip(offsets(before), offsets(after))):
            raise Problem("The sound would be out of sync. The original was not changed.")
        if not box:
            return
        packets = []
        for f, s in ((path, v), (temp, main[1])):
            packets.append(self.capture(job, server, [server.tool("ffprobe"), "-v", "error", "-count_packets", "-select_streams", str(s["index"]),
                                                      "-show_entries", "stream=nb_read_packets", "-of", "csv=p=0", f]).strip().strip(","))
        if packets[0] != packets[1]:
            raise Problem("Frames are missing from the result. The original was not changed.")
        for part in (.2, .5, .8):  # the remaining picture has to be identical, bit for bit
            hashes = []
            for f, s, crop in ((path, v, ["-vf", box]), (temp, main[1], [])):
                out = self.capture(job, server, [server.tool("ffmpeg"), "-v", "error", "-nostdin", "-noaccurate_seek", "-ss", f"{a * part:.2f}", "-i", f,
                                                 "-map", f"0:{s['index']}", "-frames:v", "12", *crop, "-f", "framemd5", "-"])
                hashes.append({x.split()[-1] for x in out.splitlines() if x and x[0] != "#"})
            if len(hashes[0] & hashes[1]) * 2 < len(hashes[0]):
                raise Problem("The picture differs from the original. The original was not changed.")
        self.jobs.note(job, "Same frames, same picture, same tracks.")

    # -- afterwards

    def restore(self, key):
        e = self.get(key)
        app = app_for(e["app"])
        if not e.get("original"):
            raise Problem("The original was not kept.")
        path = app.host_path(e["path"])
        app.server.run(["mv", "-f", "--", e["original"], path])
        app.server.run(["rmdir", "--", posixpath.dirname(e["original"])], check=False)
        self.put(key, **{**e, "size": int(app.server.run(["stat", "-c", "%s", "--", path])[1]), "original": "", "status": "ignored",
                         "reason": "Original restored"})
        self.tell(None, app, e["item"])

    def discard(self, keys):
        for key in keys:
            e = self.get(key)
            if e.get("original"):
                if posixpath.basename(posixpath.dirname(e["original"])) not in (KEPT, OLD_KEPT):
                    raise Problem("That is not a kept original.")
                server = app_for(e["app"]).server
                server.run(["rm", "-f", "--", e["original"]], timeout=600)
                server.run(["rmdir", "--", posixpath.dirname(e["original"])], check=False)
                self.put(key, **{**e, "original": ""})

    def watch(self):
        """Every few minutes, look at files that arrived since an automatic rule was made."""
        while True:
            time.sleep(RULE_SECONDS)
            taken = set()
            for rule in [r for r in CONFIG.get("rule", []) if r["type"] == "bars" and r["enabled"] and r["auto"]]:
                for id_ in rule["clients"]:
                    if id_ in taken or id_ not in APPS:
                        continue
                    taken.add(id_)  # the first rule that names a client wins
                    try:
                        new = [f[0] for f in self.media(APPS[id_]) if f[4] > rule["since"] and f"{id_}|{f[0]}" not in self.seen]
                        if new:
                            self.jobs.add(kind="scan", mode="scan", title=f"Black bars in {plural(len(new), 'new file')}", size=0, only=new,
                                          rule=rule["id"], **{"from": id_, "to": id_})
                    except Problem:
                        pass  # not answering, or already queued: try again next time


def plural(n, word):
    return f"{n} {word}" + ("" if n == 1 else "s")


def ffmpeg_problem(codes, tail, src, dst):
    text, lines = "\n".join(tail), [t for t in tail if t.strip()]
    if 127 in codes:
        return f"ffmpeg is not installed on {src.name}. Install it, or set its folder under Settings, Servers."
    if "nvenc" in text and re.search(r"Unknown encoder|Cannot load|No capable|OpenEncodeSession", text):
        return f"{src.name} has no NVIDIA card that ffmpeg can use. Pick another encoder in the rule."
    if "No space left" in text:
        return f"{src.name} ran out of disk space. The original was not changed."
    return f"ffmpeg failed: {lines[-1] if lines else 'no message'}"


# ---------------------------------------------------------------- rules

RULE_SECONDS = int(os.environ.get("FREIGHTARR_RULE_SECONDS", 600))


def check_rules(config, apps):
    for r in config.get("rule", []):
        name = r.get("name", "")
        if not name:
            raise Problem("Give the rule a name.")
        if r["type"] == "place":
            if r["to"] != "free" and (r["to"] not in apps or apps[r["to"]].kind != r["kind"]):
                raise Problem(f"The rule “{name}” sends titles to {r['to'] or 'nowhere'}, which does not exist. Change or delete the rule first.")
        elif r["type"] == "bars":
            if missing := [c for c in r["clients"] if c not in apps]:
                raise Problem(f"The rule “{name}” still uses {missing[0]}. Change or delete the rule first.")
            if not r["clients"]:
                raise Problem("Pick at least one client.")
            check_bars(r)
        else:
            raise Problem(f"Unknown rule type “{r['type']}”.")


def check_bars(o):
    if o["method"] not in ("lossless", "auto", "reencode") or o["encoder"] not in ENCODERS or o["shape"] not in ("any", "wide"):
        raise Problem("Unknown black bar option.")
    if not isinstance(o["quality"], int) or not 0 <= o["quality"] <= 40:
        raise Problem("Quality must be between 0 and 40.")


def rule_data(b):
    r = {"id": b.get("id") or uuid.uuid4().hex[:12], "type": b["type"], "name": str(b["name"]).strip(), "enabled": b.get("enabled", True) is True}
    if r["type"] == "place":
        r |= {"kind": b["kind"], "to": b["to"], "profiles": [str(p) for p in b.get("profiles", [])],
              "genres": [g.strip() for g in b.get("genres", []) if g.strip()]}
        for k in ("year_from", "year_to", "min_free"):
            if b.get(k) not in (None, "", 0):
                r[k] = int(b[k])
    else:
        r |= {"clients": list(b["clients"]), "auto": b.get("auto") is True, "since": b.get("since") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        r |= {k: type(d)(b.get(k, d)) for k, d in BARS_DEFAULTS.items()}
    return r


def save_rule(b):
    def fn(c):
        rules = c.setdefault("rule", [])
        old = next((r for r in rules if r["id"] == b.get("id")), None)
        new = rule_data({**b, "since": old["since"] if old and old.get("auto") and "since" in old else None})
        if old:
            rules[rules.index(old)] = new
        else:
            rules.append(new)
    change(fn)


def move_rule(b):
    def fn(c):
        rules = c["rule"]
        i = next(i for i, r in enumerate(rules) if r["id"] == b["id"])
        same = [n for n, r in enumerate(rules) if r["type"] == rules[i]["type"]]
        at = same.index(i) + (-1 if b["up"] else 1)
        if 0 <= at < len(same):
            rules[i], rules[same[at]] = rules[same[at]], rules[i]
    change(fn)


def delete_rule(b):
    change(lambda c: c.update(rule=[r for r in c.get("rule", []) if r["id"] != b["id"]]))


def rename_in_rules(c, old, new):
    for r in c.get("rule", []):
        if r.get("to") == old:
            r["to"] = new
        if "clients" in r:
            r["clients"] = [new if x == old else x for x in r["clients"]]


def place(b):
    """Decide where a new title should go: the first matching rule, or else the most free space."""
    profile, year = b["profile"], b.get("year") or 0
    genres = {g.lower() for g in b.get("genres") or []}
    options = {}

    def look(app):
        try:
            p = next((p["id"] for p in app.profiles() if p["name"] == profile), None)
            root = max(app.roots(), key=lambda r: r["free"] or 0, default=None)
        except Problem:
            return
        if p is not None and root:
            coming = sum(j["size"] for j in JOBS.jobs if j["state"] in ("queued", "running") and j["to"] == app.id and j["kind"] == "title")
            options[app.id] = {"app": app.id, "profile": p, "root": root["path"], "free": max((root["free"] or 0) - coming, 0)}
    parallel(look, [a for a in APPS.values() if a.kind == b["kind"]])
    if not options:
        raise Problem(f"No client that answers has a quality profile called “{profile}” and a root folder.")
    emptiest = max(options.values(), key=lambda o: o["free"])
    passed = ""
    for r in CONFIG.get("rule", []):
        if r["type"] != "place" or not r["enabled"] or r["kind"] != b["kind"]:
            continue
        if (r["profiles"] and profile not in r["profiles"] or r["genres"] and not genres & {g.lower() for g in r["genres"]}
                or year < r.get("year_from", 0) or year > r.get("year_to", 9999)):
            continue
        goal = emptiest if r["to"] == "free" else options.get(r["to"])
        if goal and goal["free"] >= r.get("min_free", 0) * GIB:
            return {**goal, "why": f"Rule: {r['name']}"}
        passed = passed or f"“{r['name']}” matched, but {r['to']} " + ("is too full" if goal else f"is not answering or has no “{profile}” profile") + ". "
    return {**emptiest, "why": passed + "Most free space"}


def api_rules(_):
    return {"rules": CONFIG.get("rule", []), "defaults": BARS_DEFAULTS,
            "found": sum(e["status"] == "bars" for e in BARS.seen.values())}


def api_bars(_):
    with BARS.lock:
        return sorted(BARS.seen.values(), key=lambda e: e["title"].lower())


def scan_bars(b):
    app = app_for(b["app"])
    JOBS.add(kind="scan", mode="scan", title=f"Black bars on {app.id}", size=0, **{"from": app.id, "to": app.id})


def remove_bars(b):
    check_bars({**BARS_DEFAULTS, **b["options"]})
    BARS.queue(b["keys"], b["options"])


def ignore_bars(b):
    for key in b["keys"]:
        e = BARS.get(key)
        BARS.put(key, **{**e, "status": "ignored" if e["status"] != "ignored" else "bars" if e.get("crop") else "clean", "reason": ""})


# ---------------------------------------------------------------- web API

def app_for(id_):
    if id_ not in APPS:
        raise Problem(f"No app called {id_} in the config.")
    return APPS[id_]


def server_for(name):
    if name not in SERVERS:
        raise Problem(f"No server called {name} in the config.")
    return SERVERS[name]


def parallel(fn, things):
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return list(pool.map(fn, things))


def api_overview(_):
    def look(app):
        d = {"id": app.id, "server": app.server.name, "name": app.name, "kind": app.kind, "url": app.url,
             "error": "", "profiles": [], "roots": []}
        try:
            d.update(profiles=app.profiles(), roots=app.roots())
        except Problem as e:
            d["error"] = str(e)
        return d
    return {"servers": [{"name": s.name, "browse": s.browse} for s in SERVERS.values()],
            "default_login": default_login(CONFIG), "apps": parallel(look, APPS.values()), "method": option("method"),
            "methods": {k: {x: m.get(x) for x in ("name", "about", "resume", "relay")} for k, m in METHODS.items()}}


def api_library(q):
    apps = [a for a in APPS.values() if a.kind == q["kind"]]
    errors, merged = [], {}

    def load(app):
        try:
            return app, app.items()
        except Problem as e:
            errors.append(str(e))
            return app, []
    for app, items in parallel(load, apps):
        for i in items:
            row = merged.setdefault(i[app.ref], {"ref": i[app.ref], "title": i["title"], "year": i.get("year"),
                                                 "sort": i.get("sortTitle") or i["title"].lower(), "on": {}})
            row["on"][app.id] = app.summary(i)
    return {"titles": sorted(merged.values(), key=lambda r: r["sort"]), "errors": errors}


def api_edit(b):
    app, ids = app_for(b["app"]), [int(i) for i in b["ids"]]
    match b["action"]:
        case "monitor": app.edit(ids, monitored=True)
        case "unmonitor": app.edit(ids, monitored=False)
        case "profile": app.edit(ids, qualityProfileId=int(b["profile"]))
        case "search": app.search(ids)
        case "refresh": app.refresh(ids)
        case "season": app.season(ids[0], int(b["season"]), b["monitored"] is True)
        case "season-search": app.command("SeasonSearch", seriesId=ids[0], seasonNumber=int(b["season"]))
        case "delete":
            for i in ids:
                app.delete(i, files=b.get("files") is True)
        case other: raise Problem(f"Unknown action {other}.")


def api_lookup(q):
    """Search for new titles. app is a client, or auto:sonarr / auto:radarr to leave the choice to the rules."""
    auto = q["app"].removeprefix("auto:") if q["app"].startswith("auto:") else None
    apps = [a for a in APPS.values() if a.kind == auto] if auto else [app_for(q["app"])]
    where, results, problem = collections.defaultdict(list), None, Problem("No client is set up for this.")

    def have(app):
        try:
            return app, {i[app.ref] for i in app.items()}
        except Problem as e:
            return app, e
    for app, refs in parallel(have, apps):
        if isinstance(refs, Problem):
            problem = refs
            continue
        for ref in refs:
            where[ref].append(app.id)
        if results is None:
            results = app.lookup(q["term"])
    if results is None:
        raise problem
    ref = apps[0].ref
    return [{"ref": r.get(ref), "title": r["title"], "year": r.get("year"), "overview": (r.get("overview") or "")[:400],
             "poster": r.get("remotePoster") if str(r.get("remotePoster")).startswith("https://") else None,
             "by": r.get("network") or r.get("studio") or "", "status": r.get("status", ""), "genres": r.get("genres") or [],
             "on": where.get(r[ref], []), "have": bool(where.get(r[ref]))} for r in results[:20] if r.get(ref)]


def api_add(b):
    app_for(b["app"]).add(int(b["ref"]), int(b["profile"]), True, root=b["root"], search=b.get("search") is True)


def api_title(q):
    app = app_for(q["app"])
    return app.details(app.item(q["id"]))


def api_system(_):
    disks = []
    for s in SERVERS.values():
        for p in s.browse:
            try:
                nums = re.search(r"(\d+)\s+\d+\s+(\d+)\s+\d+%", s.run(["df", "-PB1", "--", p])[1])
                disks.append({"server": s.name, "path": p, "total": int(nums[1]), "free": int(nums[2])})
            except (Problem, TypeError):
                pass  # the health checks already report this server
    return {"checks": list(checks()), "disks": disks, "python": sys.version.split()[0], "state": str(STATE),
            "config": str(CONFIG_PATH)}


def check_mode(b):
    if b["mode"] not in ("copy", "move"):
        raise Problem("Mode must be copy or move.")
    if b.get("method") and b["method"] not in METHODS:
        raise Problem("Unknown transfer method.")


def api_transfer(b):
    a, z = app_for(b["from"]), app_for(b["to"])
    check_mode(b)
    if a is z or a.kind != z.kind:
        raise Problem("Pick two different apps of the same kind.")
    items = {i["id"]: i for i in a.items()}
    for id_ in b["ids"]:
        if id_ not in items:
            raise Problem("That title is no longer in the library. Reload the page.")
        JOBS.add(kind="title", mode=b["mode"], method=b.get("method") or option("method"), item=id_, root=b["root"], profile=int(b["profile"]),
                 title=items[id_]["title"], size=a.summary(items[id_])["size"], **{"from": a.id, "to": z.id})


def api_transfer_files(b):
    a, z = server_for(b["from"]), server_for(b["to"])
    check_mode(b)
    for p in b["paths"]:
        if not a.within_browse(p, strict=True) or not z.within_browse(b["dest"]):
            raise Problem("Both ends must be inside the folders listed under “browse”.")
        JOBS.add(kind="files", mode=b["mode"], method=b.get("method") or option("method"), path=clean(p), dest=clean(b["dest"]), title=posixpath.basename(clean(p)),
                 size=0, **{"from": a.name, "to": z.name})


# ---------------------------------------------------------------- settings

SAVED = "# Saved by Freightarr. Edit it here or under Settings; restart Freightarr after editing by hand.\n"


def toml(v):
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(map(toml, v)) + "]"
    return "{ " + ", ".join(f"{json.dumps(k, ensure_ascii=False)} = {toml(x)}" for k, x in v.items()) + " }" if v else "{}"


def dump_config(config):
    def table(d, skip=()):
        return "".join(f"{k} = {toml(v)}\n" for k, v in d.items() if k not in skip)
    out = SAVED
    for name, d in config.items():
        if name == "server":
            continue
        for one in d if isinstance(d, list) else [d]:
            out += (f"\n[[{name}]]\n" if isinstance(d, list) else f"\n[{name}]\n") + table(one)
    for s in config.get("server", []):
        out += "\n[[server]]\n" + table(s, ("app",))
        for a in s.get("app", []):
            out += "\n[[server.app]]\n" + table(a)
    if tomllib.loads(out) != {k: v for k, v in config.items() if v != []}:
        raise Problem("A value contains characters that can’t be saved.")
    return out


def save_config(new):
    text = dump_config(new)
    try:
        CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
        if CONFIG_PATH.exists() and not (old := CONFIG_PATH.read_text()).startswith((SAVED, SAVED.replace("Freightarr", "Ferryarr"))):
            backup = CONFIG_PATH.with_suffix(".toml.bak")  # a hand-written file, comments and all
            backup.touch(0o600)
            backup.write_text(old)
        tmp = CONFIG_PATH.with_suffix(".tmp")
        tmp.unlink(missing_ok=True)
        tmp.touch(0o600)
        tmp.write_text(text)
        if CONFIG_PATH.exists() and os.geteuid() == 0:  # keep the owner, in case the service is not run by root
            os.chown(tmp, CONFIG_PATH.stat().st_uid, CONFIG_PATH.stat().st_gid)
        tmp.replace(CONFIG_PATH)
        remember_config()
    except OSError as e:
        raise Problem(f"Could not save {CONFIG_PATH}: {e.strerror}.")


def change(fn):
    """Apply fn to a copy of the config. Only if the result is valid, save it and start using it."""
    global CONFIG, SERVERS, APPS
    with JOBS.wake:
        try:
            sync_config()
        except Problem as e:
            raise Problem(f"Nothing was saved, because the config file was changed by hand and has a mistake. {e}")
        new = copying.deepcopy(CONFIG)
        fn(new)
        servers, apps = build(new)
        check_transfer(new["transfer"])
        check_rules(new, apps)
        save_config(new)
        CONFIG, SERVERS, APPS = new, servers, apps
        JOBS.wake.notify_all()


def check_transfer(t):
    whole = lambda k, lo, hi: isinstance(t.get(k, lo), int) and lo <= t.get(k, lo) <= hi
    if t.get("method", "rsync") not in METHODS:
        raise Problem(f"Unknown transfer method “{t['method']}”. Known: {', '.join(METHODS)}.")
    if t.get("verify", "sha256") not in HASHES:
        raise Problem(f"Unknown verify setting “{t['verify']}”. Known: {', '.join(HASHES)}.")
    if t.get("ssh_cipher", "") not in CIPHERS:
        raise Problem(f"Unknown cipher “{t['ssh_cipher']}”.")
    if not whole("simultaneous", 1, MAX_SIMULTANEOUS):
        raise Problem(f"Transfers at once must be between 1 and {MAX_SIMULTANEOUS}.")
    if not whole("rclone_transfers", 1, 32):
        raise Problem("Files at once must be between 1 and 32.")
    if not whole("daemon_port", 1, 65535):
        raise Problem("The port must be between 1 and 65535.")
    if not re.fullmatch(r"\d+(\.\d+)?[KMGkmg]?", str(t.get("bandwidth_limit", 0))):
        raise Problem("The bandwidth limit must be a number in MiB per second.")


def ssh_dir():
    return pathlib.Path.home() / ".ssh"


def api_settings(_):
    servers = []
    for raw in CONFIG.get("server", []):
        s = {k: v for k, v in raw.items() if k != "app"}
        s["apps"] = [{**{k: v for k, v in a.items() if k != "api_key"}, "name": a.get("name", a["kind"]),
                      "has_key": bool(a.get("api_key"))} for a in raw.get("app", [])]
        servers.append(s)
    return {"servers": servers, "transfer": {**TRANSFER_DEFAULTS, **CONFIG["transfer"], "bandwidth_limit": limit_mib()},
            "web": {"host": CONFIG["web"].get("host", "127.0.0.1"), "port": CONFIG["web"].get("port", 7979), "username": username(),
                    "default_login": default_login(CONFIG)},
            "ciphers": CIPHERS, "public_keys": [p.read_text().strip() for p in sorted(ssh_dir().glob("*.pub"))]}


def server_data(b):
    """Pick the known fields out of a submitted form and drop the empty ones."""
    d = {"name": str(b["name"]).strip()}
    for k in ("ssh", "key", "peer_ssh", "chown", "chmod", "ffmpeg"):
        if v := str(b.get(k) or "").strip():
            d[k] = v
    for k in ("port", "peer_port"):
        if b.get(k) not in (None, "", 22, "22"):
            d[k] = int(b[k])
            if not 0 < d[k] < 65536:
                raise Problem("The port must be between 1 and 65535.")
    d["browse"] = [str(p).strip() for p in b.get("browse", []) if str(p).strip()]
    if mounts := [{k: str(m[k]).strip() for k in ("server", "path", "at")} for m in b.get("mounts", []) if m.get("path") and m.get("at")]:
        d["mounts"] = mounts
    return d


def app_data(b, old):
    d = {"kind": b["kind"], "name": str(b.get("name") or b["kind"]).strip(), "url": str(b["url"]).strip(),
         "api_key": str(b.get("api_key") or "").strip()}
    if not d["api_key"]:
        if not old or old not in APPS:
            raise Problem("Enter the API key. You’ll find it in the app under Settings, General.")
        d["api_key"] = APPS[old].key  # the page never receives the saved key, so blank means unchanged
    d["paths"] = {str(a).strip(): str(z).strip() for a, z in b.get("paths", []) if str(a).strip() and str(z).strip()}
    return d


def in_use(*names):
    for j in JOBS.jobs:
        if j["state"] in ("queued", "running") and {j["from"], j["to"]} & set(names):
            raise Problem(f"{j['title']} is still in the queue. Wait for it or cancel it first.")


def save_server(b):
    old, data = b.get("old"), server_data(b)

    def fn(c):
        servers = c.setdefault("server", [])
        if not old:
            return servers.append(data)
        i = next((i for i, s in enumerate(servers) if s["name"] == old), None)
        if i is None:
            raise Problem("That server no longer exists.")
        if old != data["name"]:
            in_use(old, *(a.id for a in SERVERS[old].apps))
            for s in servers:
                for m in s.get("mounts", []):
                    if m["server"] == old:
                        m["server"] = data["name"]
            for a in SERVERS[old].apps:
                rename_in_rules(c, a.id, f"{data['name']}/{a.name}")
        apps = servers[i].get("app")
        servers[i] = data
        if apps:
            data["app"] = apps
    change(fn)


def save_app(b):
    old = b.get("old")
    data = app_data(b, old)

    def fn(c):
        if old:
            if old != f"{b['server']}/{data['name']}":
                in_use(old)
                rename_in_rules(c, old, f"{b['server']}/{data['name']}")
            remove_app(c, old)
        home = next((s for s in c.get("server", []) if s["name"] == b["server"]), None)
        if not home:
            raise Problem("Pick the server this client runs on.")
        home.setdefault("app", []).append(data)
    change(fn)


def remove_app(c, id_):
    server, _, name = id_.partition("/")
    for s in c.get("server", []):
        if s["name"] == server:
            s["app"] = [a for a in s.get("app", []) if a.get("name", a["kind"]) != name]


def delete_setting(b):
    def fn(c):
        if b.get("app"):
            in_use(b["app"])
            return remove_app(c, b["app"])
        in_use(b["server"], *(a.id for a in server_for(b["server"]).apps))
        c["server"] = [s for s in c["server"] if s["name"] != b["server"]]
    change(fn)


def save_transfer(b):
    change(lambda c: c["transfer"].update({k: b[k] for k in TRANSFER_DEFAULTS if k in b}))


def save_web(b, token):
    """Save address and login. Changing the login takes the current password, and signs out every other browser."""
    name, password = str(b["username"]).strip(), str(b.get("password") or "")
    new_login = bool(password) or name != username()
    if new_login and not verify_password(str(b.get("current") or "")):
        raise Problem("Enter your current password to change the username or password." if not b.get("current") else
                      "The current password is not right.")

    def fn(c):
        w = c["web"]
        w["host"], w["port"] = str(b["host"]).strip() or "127.0.0.1", int(b["port"])
        if not 0 < w["port"] < 65536:
            raise Problem("The port must be between 1 and 65535.")
        if new_login:
            set_login(w, name, password)
        if w["host"] not in LOOPBACK and default_login(c):
            raise Problem("Choose your own password before opening Freightarr to the network. Everyone knows the default one, "
                          "and this page can delete media.")
    change(fn)
    if new_login:
        SESSIONS.end_others(token)


def test_server(b):
    """Try a server as entered, saved or not. Uses a fresh connection so an old login can't hide a mistake."""
    s = Server(server_data(b))

    def run(*cmd):
        return subprocess.run(s.argv(cmd, transfer=True), capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=40)
    try:
        p = run("uname", "-sr")
    except (subprocess.TimeoutExpired, FileNotFoundError):
        raise Problem("No answer. Check the address and port.")
    if p.returncode:
        if "HAS CHANGED" in p.stderr:
            raise Problem("The host key is different from the one you trusted before. If you reinstalled the server, remove the old key "
                          "with ssh-keygen -R. If you didn’t, something else is answering at this address.")
        if "Host key verification failed" in p.stderr:
            return {"ok": False, "unknown_host": scan_host(s), "lines": []}
        raise Problem(f"Login failed: {ssh_hint(p.stderr.strip())}")
    lines = [{"ok": True, "text": f"Logged in. {p.stdout.strip()}"}]
    for tool in ("rsync", "tar", "scp", "rclone"):
        have = run("sh", "-c", f"command -v {tool}").returncode == 0
        lines.append({"ok": have or tool != "rsync", "text": f"{tool} is {'installed' if have else 'not installed'}"})
    have = run(s.tool("ffmpeg"), "-version").returncode == 0 and run(s.tool("ffprobe"), "-version").returncode == 0
    lines.append({"ok": have or not s.ffmpeg, "text": f"ffmpeg is {'installed' if have else 'not installed, only needed for removing black bars'}"})
    for p in s.browse:
        found = run("test", "-d", p).returncode == 0
        lines.append({"ok": found, "text": f"{p} {'found' if found else 'is not a folder there'}"})
    for m in s.mounts:
        found = run("test", "-d", m["at"]).returncode == 0
        lines.append({"ok": found, "text": f"Share {m['at']} {'found' if found else 'is not there'}"})
    return {"ok": all(x["ok"] for x in lines), "lines": lines}


def list_folders(b):
    """The folders directly inside one folder, for the folder picker. Works for servers that are not saved yet."""
    if b.get("saved"):
        s = server_for(b["saved"])
    else:  # only what is needed to log in, so that a half-filled form does not get in the way
        s = Server(server_data({"name": "this server", "browse": [], **{k: b.get(k) for k in ("ssh", "port", "key")}}))
    path = clean(b.get("path") or "/")
    out = s.run(["find", path.rstrip("/") + "/", "-mindepth", "1", "-maxdepth", "1", "-printf", r"%Y\t%f\0"], timeout=30, check=False)[1]
    if not out and not s.test("-d", path):
        raise Problem(f"{path} is not a folder on this server.")
    if not out and not s.test("-r", path):
        raise Problem(f"You don’t have permission to look inside {path}.")
    names = [n for kind, n in (x.split("\t", 1) for x in out.split("\0") if x) if kind == "d"]
    names = [n for n in names if n.encode(errors="surrogateescape").decode(errors="replace") == n]
    if path == "/":
        names = [n for n in names if n not in ("proc", "sys", "dev")]  # made up by the system, never real files
    return {"path": path, "folders": sorted(names, key=str.lower)}


def scan_host(s):
    c = s.resolve()
    out = subprocess.run(["ssh-keyscan", "-T", "8", "-p", c.get("port", "22"), "--", c.get("hostname", "")], capture_output=True, text=True).stdout
    keys = [x for x in out.splitlines() if x and not x.startswith("#")]
    if not keys:
        raise Problem("The server answered but did not show a host key.")
    prints = subprocess.run(["ssh-keygen", "-lf", "-"], input="\n".join(keys) + "\n", capture_output=True, text=True).stdout
    return {"keys": keys, "fingerprints": [f"{x.split()[-1].strip('()')} {x.split()[1]}" for x in prints.splitlines()]}


def trust_host(b):
    """Remember exactly the keys whose fingerprints were shown."""
    for k in b["keys"]:
        if not re.fullmatch(r"[\w.:\[\]-]+ (ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp\d+) [A-Za-z0-9+/=]+", k):
            raise Problem("That is not a host key.")
    ssh_dir().mkdir(mode=0o700, exist_ok=True)
    f = ssh_dir() / "known_hosts"
    old = f.read_text() if f.exists() else ""
    f.touch(0o600)
    with f.open("a") as out:
        out.write(("\n" if old and not old.endswith("\n") else "") + "\n".join(b["keys"]) + "\n")


def create_key(_):
    if list(ssh_dir().glob("*.pub")):
        raise Problem("There is already a key.")
    ssh_dir().mkdir(mode=0o700, exist_ok=True)
    p = subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "freightarr", "-f", str(ssh_dir() / "id_ed25519")],
                       capture_output=True, text=True, stdin=subprocess.DEVNULL)
    if p.returncode:
        raise Problem(p.stderr.strip() or "ssh-keygen failed.")


def test_app(b):
    a = App(server_for(b["server"]), app_data(b, b.get("old")))
    status = a.call("GET", "system/status", timeout=15)
    name = status.get("appName", "")
    if name and name.lower() != a.kind:
        raise Problem(f"This is {name}, not {a.kind.capitalize()}.")
    roots = []
    for r in a.roots():
        d = {"path": r["path"].rstrip("/") or "/", "host": None, "ok": False, "text": ""}
        try:
            d["host"] = a.host_path(r["path"])
            d["ok"] = a.server.test("-d", d["host"])
            d["text"] = f"found on {a.server.name}" if d["ok"] else f"does not exist on {a.server.name}"
        except Problem:
            d["text"] = "needs a path mapping"
        roots.append(d)
    return {"version": status.get("version", ""), "roots": roots}


def test_method(b):
    """Send one tiny file each way between every pair of servers, exactly as a real transfer would."""
    if b["method"] not in METHODS:
        raise Problem("Unknown transfer method.")
    results = []
    for x in SERVERS.values():
        for y in SERVERS.values():
            if x is y:
                continue
            job = {"id": "test-" + uuid.uuid4().hex[:8], "method": b["method"], "log": [], "size": 9}
            try:
                if not (x.browse and y.browse):
                    raise Problem("Add a folder to both servers first.")
                a, z = x.browse[0] + "/.freightarr-test-out", y.browse[0] + "/.freightarr-test-in"
                try:
                    x.run(["sh", "-c", 'mkdir -p "$1" && echo freightarr > "$1/it works [1].txt"', "sh", a])
                    JOBS.copy(job, x, y, a + "/", z + "/")
                    JOBS.verify(job, x, y, a + "/", z + "/")
                finally:
                    x.run(["rm", "-rf", "--", a], check=False)
                    y.run(["rm", "-rf", "--", z], check=False)
                results.append({"ok": True, "text": f"{x.name} to {y.name} works"})
            except Problem as e:
                results.append({"ok": False, "text": f"{x.name} to {y.name}: {e}"})
    if not results:
        raise Problem("Add a second server first.")
    return results


GET = {
    "/api/rules": api_rules,
    "/api/bars": api_bars,
    "/api/settings": api_settings,
    "/api/overview": api_overview,
    "/api/library": api_library,
    "/api/lookup": api_lookup,
    "/api/title": api_title,
    "/api/system": api_system,
    "/api/browse": lambda q: server_for(q["server"]).listing(q["path"]),
    "/api/jobs": lambda _: JOBS.jobs[::-1],
}
POST = {
    "/api/rules/save": save_rule,
    "/api/rules/move": move_rule,
    "/api/rules/delete": delete_rule,
    "/api/place": place,
    "/api/bars/scan": scan_bars,
    "/api/bars/remove": remove_bars,
    "/api/bars/ignore": ignore_bars,
    "/api/bars/restore": lambda b: BARS.restore(b["key"]),
    "/api/bars/discard": lambda b: BARS.discard(b["keys"]),
    "/api/settings/server": save_server,
    "/api/settings/app": save_app,
    "/api/settings/transfer": save_transfer,
    "/api/settings/delete": delete_setting,
    "/api/settings/test-server": test_server,
    "/api/settings/folders": list_folders,
    "/api/settings/test-app": test_app,
    "/api/settings/test-method": test_method,
    "/api/settings/trust": trust_host,
    "/api/settings/create-key": create_key,
    "/api/edit": api_edit,
    "/api/add": api_add,
    "/api/transfer": api_transfer,
    "/api/transfer-files": api_transfer_files,
    "/api/jobs/cancel": lambda b: JOBS.stop(b["id"]),
    "/api/jobs/retry": lambda b: JOBS.retry(b["id"]),
    "/api/jobs/remove": lambda b: JOBS.remove(b["id"]),
    "/api/jobs/clear": lambda _: JOBS.clear(),
}


# ---------------------------------------------------------------- signing in

DEFAULT_LOGIN = "freightarr"            # both the username and the password, until they are changed
LOOPBACK = ("127.0.0.1", "localhost", "::1")
COOKIE = "freightarr_session"
DAY = 24 * 3600


def hash_password(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return f"scrypt:{salt}:{hashlib.scrypt(password.encode(), salt=salt.encode(), n=2 ** 15, r=8, p=1, maxmem=2 ** 26).hex()}"


@functools.lru_cache(8)
def is_default(stored):
    return matches(DEFAULT_LOGIN, stored)


def matches(password, stored):
    if stored.startswith("scrypt:"):
        return hmac.compare_digest(hash_password(password, stored.split(":")[1]), stored)
    return hmac.compare_digest(password.encode(), stored.encode())  # typed into the config by hand


def default_login(config):
    """True as long as the password is the one everybody knows."""
    return is_default(str(config["web"].get("password") or DEFAULT_LOGIN))


def login_of(config):
    return config["web"].get("username"), config["web"].get("password")


def username():
    return str(CONFIG["web"].get("username") or DEFAULT_LOGIN)


def verify_password(password):
    return matches(password, str(CONFIG["web"].get("password") or DEFAULT_LOGIN))


def set_login(web, name, password):
    """Change the login in a [web] table. An empty password keeps the current one."""
    if not name:
        raise Problem("The username can’t be empty.")
    if password and len(password) < 8:
        raise Problem("Use a password of at least 8 characters.")
    web["username"] = name
    if password:
        web["password"] = hash_password(password)


class Sessions:
    """Who is signed in. Only a hash of each cookie is stored, so the file is of no use to anyone who reads it."""

    def __init__(self):
        self.file = STATE / "sessions.json"
        self.lock = threading.Lock()
        self.failed = collections.defaultdict(list)     # address: times of wrong passwords
        try:
            self.known = json.loads(self.file.read_text())
        except (OSError, ValueError):
            self.known = {}

    @staticmethod
    def key(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def save(self):
        self.known = {k: s for k, s in self.known.items() if s["until"] > time.time()}
        tmp = self.file.with_suffix(".tmp")
        tmp.unlink(missing_ok=True)
        tmp.touch(0o600)
        tmp.write_text(json.dumps(self.known))
        tmp.replace(self.file)

    def start(self, address, name, password, stay):
        now = time.time()
        with self.lock:
            recent = self.failed[address] = [t for t in self.failed[address] if t > now - 60]
            if len(recent) >= 5:
                raise Problem("Too many wrong passwords. Wait a minute and try again.")
            recent.append(now)  # counted before checking, so that parallel tries can't slip through
        good = verify_password(password)
        if not (hmac.compare_digest(name.strip().lower().encode(), username().lower().encode()) and good):
            raise Problem("Wrong username or password.")
        token = secrets.token_urlsafe(32)
        with self.lock:
            self.failed.pop(address, None)
            self.known[self.key(token)] = {"until": now + (30 * DAY if stay else DAY), "stay": stay}
            self.save()
        return token

    def valid(self, token):
        with self.lock:
            s = self.known.get(self.key(token)) if token else None
            if not s or s["until"] < time.time():
                return False
            if not s["stay"] and s["until"] < time.time() + DAY / 2:  # still in use, so keep it going
                s["until"] = time.time() + DAY
                self.save()
            return True

    def end(self, token):
        with self.lock:
            self.known.pop(self.key(token), None)
            self.save()

    def reset(self):
        """The login was changed from outside: sign everybody out, and forget earlier wrong tries."""
        with self.lock:
            self.known = {}
            self.failed.clear()
            self.save()

    def end_others(self, token):
        with self.lock:
            self.known = {k: s for k, s in self.known.items() if k == self.key(token)}
            self.save()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, code, data, kind="application/json", **headers):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(code)
        for k, v in {"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store",
                     "X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff",
                     **{k.replace("_", "-"): v for k, v in headers.items()}}.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def token(self):
        try:
            c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return ""
        return c[COOKIE].value if COOKIE in c else ""

    def trusted_name(self):
        """With the default password, only answer to this machine's own names. Otherwise a website could point its
        own name at this address and sign in with the password everybody knows."""
        return not default_login(CONFIG) or urllib.parse.urlsplit("//" + self.headers.get("Host", "")).hostname in LOOPBACK

    def allowed(self):
        if not self.trusted_name():
            self.reply(403, {"error": "Freightarr still has its default password, so it only opens as localhost. Open it there and "
                                      "choose your own password under Settings, General."})
        elif not SESSIONS.valid(self.token()):
            self.reply(401, {"error": "Sign in first."})
        else:
            return True
        return False

    def sign_in(self, b):
        if not self.trusted_name():
            return self.allowed()
        try:
            token = SESSIONS.start(self.client_address[0], str(b["username"]), str(b["password"]), b.get("stay") is True)
        except Problem as e:
            return self.reply(400, {"error": str(e)})
        except KeyError:
            return self.reply(400, {"error": "Enter a username and password."})
        keep = f"; Max-Age={30 * DAY}" if b.get("stay") is True else ""
        self.reply(200, None, Set_Cookie=f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{keep}")

    def sign_out(self):
        SESSIONS.end(self.token())
        self.reply(200, None, Set_Cookie=f"{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0")

    def handle_api(self, fn, args):
        try:
            self.reply(200, fn(args) if args is not None else None)
        except Problem as e:
            self.reply(400, {"error": str(e)})
        except (KeyError, ValueError, TypeError) as e:
            self.reply(400, {"error": f"Bad request: {type(e).__name__} {e}"})
        except (BrokenPipeError, ConnectionResetError):
            pass

    @staticmethod
    def sync():
        try:
            sync_config()
        except (Problem, OSError):
            pass  # a mistake in the file: go on with the settings from before

    def do_GET(self):
        self.sync()
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/":  # holds no data itself: it shows the sign-in page until there is a session
            return self.reply(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if url.path == "/api/session":
            return self.reply(200, {"signed_in": self.trusted_name() and SESSIONS.valid(self.token()), "default_login": default_login(CONFIG)})
        if not self.allowed():
            return
        if url.path == "/image":
            q = dict(urllib.parse.parse_qsl(url.query))
            name = {"poster": "poster-250.jpg", "fanart": "fanart-360.jpg"}.get(q.get("type"))
            app = APPS.get(q.get("app"))
            found = app.image(q["id"], name) if app and name and q.get("id", "").isdigit() else None
            if not found:
                return self.reply(404, b"", "text/plain")
            return self.reply(200, found[1], found[0], Cache_Control="private, max-age=86400")
        if fn := GET.get(url.path):
            return self.handle_api(fn, dict(urllib.parse.parse_qsl(url.query)))
        self.reply(404, {"error": "Not found"})

    def do_POST(self):
        self.sync()
        length = self.headers.get("Content-Length") or "0"
        if not length.isdigit() or int(length) > 10 ** 7:
            self.close_connection = True
            return self.reply(413, {"error": "Too much data."})
        body = self.rfile.read(int(length))
        path = urllib.parse.urlsplit(self.path).path
        if path != "/api/sign-in" and not self.allowed():
            return
        # Other websites cannot set this header, so they cannot make the browser act here.
        if self.headers.get("X-Freightarr") != "1":
            return self.reply(403, {"error": "Missing X-Freightarr header."})
        fn = POST.get(path)
        if path == "/api/settings/web":
            fn = functools.partial(save_web, token=self.token())
        if not fn and path not in ("/api/sign-in", "/api/sign-out"):
            return self.reply(404, {"error": "Not found"})
        try:
            args = json.loads(body or b"{}")
        except ValueError:
            return self.reply(400, {"error": "Body is not JSON."})
        if path == "/api/sign-out":
            return self.sign_out()
        if path == "/api/sign-in":
            return self.sign_in(args if isinstance(args, dict) else {})
        self.handle_api(fn, args)


# ---------------------------------------------------------------- startup

def build(config):
    """Turn config data into servers and apps, or raise a Problem that says what is wrong."""
    try:
        servers = [Server(s) for s in config.get("server", [])]
    except KeyError as e:
        raise Problem(f"A server or client is missing {e}.")
    apps = [a for s in servers for a in s.apps]
    if len({s.name for s in servers}) != len(servers):
        raise Problem("Another server already has that name.")
    if len({a.id for a in apps}) != len(apps):
        raise Problem("Another client on that server already has that name.")
    return {s.name: s for s in servers}, {a.id: a for a in apps}


def read_config(path):
    """Read and check a config file. Returns the config, its servers and its apps."""
    try:
        with open(path, "rb") as f:
            config = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise Problem(f"{path} is not valid TOML: {e}")
    return prepare(config, path)


def prepare(config, path):
    config.setdefault("web", {})
    config.setdefault("transfer", {})
    try:
        servers, apps = build(config)
        check_transfer(config["transfer"])
        check_rules(config, apps)
    except Problem as e:
        raise Problem(f"{path}: {e}")
    return config, servers, apps


def config_stamp():
    try:
        st = CONFIG_PATH.stat()
        return st.st_ino, st.st_mtime_ns, st.st_size
    except OSError:
        return None


def remember_config():
    global CONFIG_STAMP
    CONFIG_STAMP = config_stamp()


def load_config(path, create=False):
    global CONFIG, CONFIG_PATH, SERVERS, APPS
    CONFIG_PATH = pathlib.Path(path)
    remember_config()
    try:
        CONFIG, SERVERS, APPS = read_config(path)
        if os.stat(path).st_mode & 0o077:
            print(f"Note: {path} holds API keys and other users can read it. Run: chmod 600 {path}", file=sys.stderr)
    except FileNotFoundError:
        if not create:
            sys.exit(f"No config at {path}. Start Freightarr and add your servers under Settings.")
        print(f"No config yet. Add your servers under Settings; they are saved to {path}.")
        CONFIG, SERVERS, APPS = prepare({}, path)
    except Problem as e:
        sys.exit(str(e))


def sync_config():
    """Take over changes made to the file by something else, such as "freightarr.py login" or a text editor.
    Without this, the next change in the page would write the old settings back."""
    global CONFIG, SERVERS, APPS
    if config_stamp() == CONFIG_STAMP:
        return
    with JOBS.wake:
        stamp = config_stamp()
        if stamp is None or stamp == CONFIG_STAMP:
            return
        before = login_of(CONFIG)
        CONFIG, SERVERS, APPS = read_config(CONFIG_PATH)
        remember_config()
        if login_of(CONFIG) != before:
            SESSIONS.reset()
        JOBS.wake.notify_all()


def checks():
    """Yield one result per thing that has to work, for the command line and for System > Status."""
    def attempt(where, label, fn):
        try:
            return {"where": where, "what": label, "ok": True, "detail": fn() or ""}
        except Problem as e:
            return {"where": where, "what": label, "ok": False, "detail": str(e)}

    def folder(s, p):
        if not s.test("-d", p):
            raise Problem(f"{p} is not a folder on {s.name}.")

    def roots(s, a):
        seen = []
        for r in a.roots():
            host = a.host_path(r["path"])
            if not s.test("-d", host):
                raise Problem(f"{r['path']} maps to {host}, which does not exist on {s.name}. Check “paths”.")
            if not s.test("-w", host):
                raise Problem(f"{host} is not writable for the SSH user.")
            seen.append(f"{r['path']} is {host}")
        return ", ".join(seen)

    def hop(x, y):
        method = option("method")
        for s in (x, y) if method != "rclone" else (x if not y.local else y,):
            for tool in METHODS[method]["tools"]:
                if s.run(["sh", "-c", f"command -v {tool}"], check=False)[0]:
                    raise Problem(f"{tool} is not installed on {s.name}, and {METHODS[method]['name']} needs it.")
        if method == "mount" and not (any(m["server"] == y.name for m in x.mounts) or any(m["server"] == x.name for m in y.mounts)):
            raise Problem(f"No share is set up between {x.name} and {y.name}.")
        if direct(method, x, y):
            p = subprocess.run(x.argv([*link(x, y), address(x, y), "true"], True), capture_output=True, text=True, stdin=subprocess.DEVNULL)
            if p.returncode:
                raise Problem(transfer_problem([p.returncode], (p.stdout + p.stderr).splitlines(), x, y))
        return METHODS[method]["name"]

    for s in SERVERS.values():
        yield attempt(s.name, "Login", lambda: s.run(["uname", "-sr"])[1].strip())
        for p in s.browse:
            yield attempt(s.name, f"Folder {p}", lambda: folder(s, p))
        for a in s.apps:
            yield attempt(s.name, f"{a.name} API", lambda: "version " + a.call("GET", "system/status")["version"])
            yield attempt(s.name, f"{a.name} root folders", lambda: roots(s, a))
        if any(c.startswith(s.name + "/") for r in CONFIG.get("rule", []) if r["type"] == "bars" for c in r["clients"]):
            yield attempt(s.name, "ffmpeg, for black bars", lambda: s.run([s.tool("ffmpeg"), "-version"])[1].split(" Copyright")[0])
    for x in SERVERS.values():
        for y in SERVERS.values():
            if x is not y:
                yield attempt(x.name, f"Transfer to {y.name}", lambda: hop(x, y))


def check():
    bad = 0
    for c in checks():
        bad += not c["ok"]
        print(f"{'ok  ' if c['ok'] else 'FAIL'}  {c['where']}: {c['what']}" + (f"\n        {c['detail']}" if c["detail"] else ""))
    print(f"\n{bad} problem(s) found." if bad else "\nEverything works.")
    return 1 if bad else 0


class WebServer(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], ConnectionError):  # a closed browser tab is not an error
            super().handle_error(request, client_address)


def adopt(new):
    """The app used to be called Ferryarr. Take over its folder the first time this version runs."""
    old = new.parent / "ferryarr"
    if old.is_dir() and not new.exists():
        old.rename(new)
        print(f"Moved {old} to {new}.")


def running():
    """Every Freightarr web page running on this system, as (process id, config file, state folder)."""
    found = []
    for p in pathlib.Path("/proc").glob("[0-9]*"):
        try:
            args = p.joinpath("cmdline").read_bytes().decode(errors="replace").split("\0")[:-1]
            at = next((n for n, a in enumerate(args[:6]) if posixpath.basename(a) in ("freightarr.py", "ferryarr.py")), None)
            if at is None or "python" not in posixpath.basename(args[0]) + posixpath.basename(os.readlink(p / "exe")):
                continue
            rest = args[at + 1:]
            if int(p.name) == os.getpid() or {"login", "check"} & set(rest):
                continue
            if os.readlink(p / "ns/mnt") != os.readlink("/proc/self/ns/mnt"):
                continue  # inside a container, where its paths mean something else
            env = dict(x.split("=", 1) for x in p.joinpath("environ").read_bytes().decode(errors="replace").split("\0") if "=" in x)
            home = pathlib.Path(env.get("HOME") or pwd.getpwuid(p.stat().st_uid).pw_dir)
            config = pathlib.Path(env.get("XDG_CONFIG_HOME") or home / ".config") / "freightarr/config.toml"
            for n, a in enumerate(rest):
                if a in ("-c", "--config") and n + 1 < len(rest):
                    config = pathlib.Path(os.readlink(p / "cwd")) / rest[n + 1]
                elif a.startswith("--config="):
                    config = pathlib.Path(os.readlink(p / "cwd")) / a.partition("=")[2]
            found.append((int(p.name), config, pathlib.Path(env.get("XDG_STATE_HOME") or home / ".local/state") / "freightarr"))
        except (OSError, KeyError, ValueError):
            continue  # gone already, or not ours to look at
    return found


def try_login(name, password):
    """Sign in to the running page with this login. True, False, or None if nothing answers."""
    host, port = str(CONFIG["web"].get("host", "127.0.0.1")), int(CONFIG["web"].get("port", 7979))
    host = "127.0.0.1" if host in ("0.0.0.0", "::", "", "localhost") else f"[{host}]" if ":" in host else host
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def post(path, body, cookie=""):
        req = urllib.request.Request(f"http://{host}:{port}{path}", data=json.dumps(body).encode(),
                                     headers={"X-Freightarr": "1", "Content-Type": "application/json", "Cookie": cookie})
        return opener.open(req, timeout=10)
    try:
        with post("/api/sign-in", {"username": name, "password": password}) as r:
            cookie = (r.headers.get("Set-Cookie") or "").split(";")[0]
        if not cookie.startswith(COOKIE):
            return False
        post("/api/sign-out", {}, cookie).close()
        return True
    except urllib.error.HTTPError:
        return False
    except OSError:
        return None


def ask_login(state, process):
    """Set the login from a terminal, and check that the running page accepts it."""
    print(f"Choose how to sign in to Freightarr. Settings file: {CONFIG_PATH}")
    try:
        name = input(f"Username [{username()}]: ").strip() or username()
        password = getpass.getpass("New password: ")
        if not password:
            raise Problem("The password can’t be empty.")
        if getpass.getpass("Repeat it: ") != password:
            raise Problem("The two passwords are not the same.")
        set_login(CONFIG["web"], name, password)
        save_config(CONFIG)
    except Problem as e:
        sys.exit(f"{e} Nothing was changed.")
    except (EOFError, KeyboardInterrupt):
        sys.exit("\nNothing was changed.")
    works = try_login(name, password)
    if works:
        return print("Done. I signed in with it to check, and it works. No restart needed.")
    try:
        (state / "sessions.json").unlink(missing_ok=True)
    except OSError:
        pass
    if works is None:
        return print("Saved. Freightarr is not running, so it will be used the next time it starts.")
    port = CONFIG["web"].get("port", 7979)
    if process:
        sys.exit(f"Saved, but the Freightarr that is running now (process {process}) did not accept it. It is probably an older version.\n"
                 f"Stop it and start the new one:\n  systemctl stop freightarr; kill {process}; systemctl start freightarr")
    sys.exit(f"Saved, but whatever answers on port {port} did not accept it, and it is not a Freightarr I can see from here.\n"
             f"Find it with: ss -ltnp | grep {port}")


def main():
    global JOBS, BARS, SESSIONS
    default = pathlib.Path(os.environ.get("XDG_CONFIG_HOME") or pathlib.Path.home() / ".config") / "freightarr/config.toml"
    ap = argparse.ArgumentParser(description="Manage Sonarr and Radarr on several servers.")
    ap.add_argument("command", nargs="?", choices=["serve", "check", "login"], default="serve")
    ap.add_argument("-c", "--config", default=default, help=f"default: {default}")
    args = ap.parse_args()
    state, process = STATE, None
    if args.command == "login":  # change the file that the running page really uses, whoever started it
        found = running()
        if args.config != default:
            found = [x for x in found if x[1].resolve() == pathlib.Path(args.config).resolve()]
        elif len(found) > 1:
            sys.exit("More than one Freightarr is running. Add -c and the settings file of the one you mean:\n"
                     + "\n".join(f"  process {pid}: -c {config}" for pid, config, _ in found))
        if found:
            process, args.config, state = found[0]
    adopt(STATE)
    if args.config == default:
        adopt(default.parent)
    load_config(args.config, create=args.command != "check")
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    if args.command == "check":
        sys.exit(check())
    if args.command == "login":
        return ask_login(state, process)
    host, port = CONFIG["web"].get("host", "127.0.0.1"), int(CONFIG["web"].get("port", 7979))
    if host not in LOOPBACK and default_login(CONFIG):
        sys.exit("Freightarr is set to open to the network, but it still has the default password, and this page can delete media.\n"
                 f"Choose your own first: python3 {pathlib.Path(__file__).resolve()} login")
    try:
        server = WebServer((host, port), Handler)
    except OSError as e:
        others = [pid for pid, _, _ in running()]
        sys.exit(f"Can’t listen on {host}:{port}: {e.strerror}."
                 + (f" Another Freightarr is already running. Stop it with: kill {others[0]}" if others else ""))
    SESSIONS = Sessions()
    JOBS = Jobs()
    BARS = Bars(JOBS)
    for _ in range(MAX_SIMULTANEOUS):
        threading.Thread(target=JOBS.work, daemon=True).start()
    threading.Thread(target=JOBS.work, args=(True,), daemon=True).start()
    threading.Thread(target=BARS.watch, daemon=True).start()
    print(f"Freightarr is at http://{host}:{port}")

    def quit_(*_):
        JOBS.kill()
        os._exit(0)
    signal.signal(signal.SIGTERM, quit_)
    signal.signal(signal.SIGINT, quit_)
    server.serve_forever()


if __name__ == "__main__":
    main()
