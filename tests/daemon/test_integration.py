#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Daemon contract/integration test against the Go TLS mock (T2/T3)."""

import array
import json
import os
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
MOCK_BIN = os.environ.get("PLAYOS_CLOUD_MOCK_BIN", "/tmp/playos-mock")
DAEMON_BIN = os.environ.get("PLAYOS_ACCOUNT_DAEMON_BIN", "/tmp/playos-account-build/playos-account")
MAGIC = 0x504C4F53


def plos_frame(obj):
    body = json.dumps(obj).encode()
    return struct.pack("<II", MAGIC, len(body)) + body


def recv_frame(sock):
    data = sock.recv(65540)
    if not data:
        return None
    magic, length = struct.unpack("<II", data[:8])
    assert magic == MAGIC, f"bad magic {magic:#x}"
    return json.loads(data[8:8 + length])


def daemon_request(sock_path, obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.settimeout(15)
    s.connect(sock_path)
    s.sendall(plos_frame(obj))
    reply = recv_frame(s)
    s.close()
    return reply


class ControlServer(threading.Thread):
    def __init__(self, path):
        super().__init__(daemon=True)
        self.path = path
        self.events = []
        self.lock = threading.Lock()
        self.stop = False
        if os.path.exists(path):
            os.unlink(path)
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.sock.bind(path)
        self.sock.listen(8)
        self.sock.settimeout(0.2)

    def run(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                req = recv_frame(conn)
                if req:
                    with self.lock:
                        self.events.append(req)
                    conn.sendall(plos_frame({"v": 1, "ok": True}))
            finally:
                conn.close()

    def shutdown(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


def mock_https(ca_path, path, data=None, method=None):
    ctx = ssl.create_default_context(cafile=ca_path)
    url = f"https://127.0.0.1:{MOCK_PORT}{path}"
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        url, data=body, method=method or ("POST" if data is not None else "GET"),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, context=ctx, timeout=10) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def bind_game(sock, pid, game_id="bunnymark", profile="default"):
    daemon_end, game_end = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    bind_conn = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    bind_conn.settimeout(5)
    bind_conn.connect(sock)
    frame = plos_frame({"v": 1, "type": "AccountGameBind", "pid": pid,
                        "game_id": game_id, "profile_id": profile})
    bind_conn.sendmsg([frame], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                array.array("i", [daemon_end.fileno()]))])
    reply = recv_frame(bind_conn)
    bind_conn.close()
    daemon_end.close()
    assert reply["ok"], reply
    game_end.settimeout(5)
    return game_end


def wait_for(predicate, timeout=15, tick=0.2, what="condition"):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = predicate()
        if v:
            return v
        time.sleep(tick)
    raise AssertionError(f"timeout waiting for {what}")


def main():
    global MOCK_PORT
    if not os.path.exists(MOCK_BIN):
        raise SystemExit(f"mock binary missing: {MOCK_BIN}")
    if not os.path.exists(DAEMON_BIN):
        raise SystemExit(f"daemon binary missing: {DAEMON_BIN}")
    MOCK_PORT = int(os.environ.get("PLAYOS_MOCK_PORT", "18443"))
    tmp = tempfile.mkdtemp(prefix="s25-daemon-")
    data_dir = os.path.join(tmp, "data")
    run_dir = os.path.join(tmp, "run")
    os.makedirs(os.path.join(data_dir, "config"), 0o700)
    os.makedirs(run_dir, 0o700)
    ca_path = os.path.join(tmp, "mock-ca.pem")
    mock = subprocess.Popen(
        [MOCK_BIN, "--addr", f"127.0.0.1:{MOCK_PORT}", "--ca-out", ca_path,
         "--interval", "5", "--expires-in", "600"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    daemon = None
    control = None
    try:
        ready = mock.stdout.readline().strip()
        assert ready.startswith("READY "), f"mock failed: {ready}"
        wait_for(lambda: _try_discovery(ca_path), what="mock discovery")

        with open(os.path.join(data_dir, "config", "universe-url"), "w") as f:
            f.write(f"https://127.0.0.1:{MOCK_PORT}\n")
        with open(os.path.join(data_dir, "config", "universe-realm"), "w") as f:
            f.write("playos\n")
        with open(os.path.join(data_dir, "config", "universe-tenant"), "w") as f:
            f.write("playos\n")
        with open(os.path.join(data_dir, "config", "universe-ca-bundle"), "w") as f:
            f.write(ca_path + "\n")
        with open(os.path.join(data_dir, "config", "profiles.json"), "w") as f:
            json.dump({"v": 1, "active": "default", "profiles": [
                {"id": "default"}, {"id": "u5"}, {"id": "u6"}]}, f)

        control_path = os.path.join(run_dir, "control.sock")
        control = ControlServer(control_path)
        control.start()

        def start_daemon():
            log = open(os.path.join(tmp, "daemon.log"), "ab")
            p = subprocess.Popen(
                [DAEMON_BIN, "--data-dir", data_dir, "--run-dir", run_dir],
                stdout=log, stderr=log)
            wait_for(lambda: os.path.exists(os.path.join(run_dir, "account.sock")),
                     what="account.sock")
            return p

        daemon = start_daemon()
        sock = os.path.join(run_dir, "account.sock")

        # State before link.
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkState", "profile_id": "default"})
        assert r["ok"] and r["state"] == "unlinked", r

        # Device-code flow.
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkStart", "profile_id": "default"})
        assert r["ok"] and r["expires_in"] == 600 and r["interval"] == 5, r
        assert r["code"] and r["url"] and r["url_complete"], r
        user_code = r["code"]
        # A second flow is busy.
        r2 = daemon_request(sock, {"v": 1, "type": "AccountLinkStart", "profile_id": "u5"})
        assert not r2["ok"] and r2["error"] == "busy", r2
        mock_https(ca_path, "/_mock/device/approve", {"user_code": user_code})
        r = wait_for(lambda: _poll_linked(sock), timeout=12, what="device link completion")
        assert r["state"] == "linked" and r["account_name"] == "player1", r
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkState", "profile_id": "default"})
        assert r["ok"] and r["state"] == "linked" and r["linked"] and r["account_name"] == "player1", r

        with control.lock:
            ev = [e for e in control.events if e.get("type") == "AccountLinkChanged"]
        assert any(e.get("profile_id") == "default" and e.get("account_id") == "acct-1" for e in ev), ev

        token_path = os.path.join(data_dir, "profiles", "default", "auth", "refresh_token")
        assert os.path.exists(token_path), "sealed token missing"
        assert (os.stat(token_path).st_mode & 0o777) == 0o600
        auth_dir = os.path.dirname(token_path)
        assert (os.stat(auth_dir).st_mode & 0o777) == 0o700
        with open(token_path, "rb") as f:
            sealed = f.read()
        assert sealed[:5] == b"PLSA1"
        assert (os.stat(os.path.join(data_dir, "system", "account")).st_mode & 0o777) == 0o700
        assert (os.stat(os.path.join(data_dir, "system", "account", "account.key")).st_mode & 0o777) == 0o600

        # Game fd binding + ticket.
        game_end = bind_game(sock, 4242)
        game_end.sendall(plos_frame({"v": 1, "type": "Ticket", "service": "cloud-saves"}))
        tr = recv_frame(game_end)
        assert tr["ok"] and tr["ticket"] and tr["expires_in"] > 0, tr
        assert tr.get("base_url") == f"https://127.0.0.1:{MOCK_PORT}", tr
        assert tr.get("title") == "bunnymark", tr
        ticket = tr["ticket"]
        assert ticket.count(".") == 2, ticket

        # Second ticket is served from cache (<1ms; same token).
        game_end.sendall(plos_frame({"v": 1, "type": "Ticket", "service": "cloud-saves"}))
        tr2 = recv_frame(game_end)
        assert tr2["ok"] and tr2["ticket"] == ticket, tr2

        # Password flow: wrong password, then correct; already_linked after.
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkPassword",
                                  "profile_id": "u5", "email": "player1",
                                  "password": "wrong"})
        assert not r["ok"] and r["error"] == "invalid_credentials", r
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkPassword",
                                  "profile_id": "u5", "email": "player1",
                                  "password": "PlayerPass123!"})
        assert r["ok"] and r["state"] == "linked" and r["account_name"] == "player1", r
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkStart", "profile_id": "u5"})
        assert not r["ok"] and r["error"] == "already_linked", r

        # Restart persistence + automatic refresh (token rotation).
        token_u5 = os.path.join(data_dir, "profiles", "u5", "auth", "refresh_token")
        with open(token_u5, "rb") as f:
            sealed_u5_before = f.read()
        with control.lock:
            before = mock_https(ca_path, "/_mock/state")
        old_refreshes = set(before["active_refresh"])
        daemon.send_signal(signal.SIGTERM)
        daemon.wait(timeout=10)
        wait_for(lambda: not os.path.exists(sock), timeout=5, what="socket cleanup")
        daemon = start_daemon()
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkState", "profile_id": "u5"})
        assert r["ok"] and r["state"] == "linked", r
        def refreshed():
            st = mock_https(ca_path, "/_mock/state")
            new = set(st["active_refresh"]) - old_refreshes
            return st if new else None
        st = wait_for(refreshed, timeout=10, what="token rotation")
        assert len(st["active_refresh"]) >= 1, st
        with open(token_u5, "rb") as f:
            sealed2 = f.read()
        assert sealed2[:5] == b"PLSA1" and sealed2 != sealed_u5_before, "refresh token not rotated on disk"

        # Unlink default: local-first, revoke, clear, no ticket.
        game_end = bind_game(sock, 4243)
        r = daemon_request(sock, {"v": 1, "type": "AccountUnlink", "profile_id": "default"})
        assert r["ok"] and r["state"] == "unlinked", r
        assert not os.path.exists(token_path), "sealed token not deleted"
        def revoked():
            st = mock_https(ca_path, "/_mock/state")
            return st if st["revoked"] else None
        wait_for(revoked, timeout=10, what="revocation")
        with control.lock:
            ev = [e for e in control.events if e.get("type") == "AccountLinkChanged"]
        assert any(e.get("profile_id") == "default" and e.get("account_id") == "" for e in ev), ev
        game_end.sendall(plos_frame({"v": 1, "type": "Ticket", "service": "cloud-saves"}))
        tr = recv_frame(game_end)
        assert not tr["ok"] and tr["error"] == "unlinked", tr

        # S112: trusted shell ServiceTicket (explicit profile/service/title).
        # `default` was just unlinked above; the linked profile is `u5`.
        r = daemon_request(sock, {"v": 1, "type": "ServiceTicket",
                                  "profile_id": "default", "service": "leaderboards",
                                  "title": "com.example.cloud-demo"})
        assert not r["ok"] and r["error"] == "unlinked", r
        r = daemon_request(sock, {"v": 1, "type": "ServiceTicket",
                                  "profile_id": "u5", "service": "leaderboards",
                                  "title": "com.example.cloud-demo"})
        assert r["ok"] and r["ticket"] and r["expires_in"] > 0, r
        assert r["base_url"] == f"https://127.0.0.1:{MOCK_PORT}", r
        assert r["ticket"].count(".") == 2, r
        # S127: the generic service path also serves cloud-save tickets.
        r = daemon_request(sock, {"v": 1, "type": "ServiceTicket",
                                  "profile_id": "u5", "service": "saves",
                                  "title": "com.example.cloud-demo"})
        assert r["ok"] and r["ticket"] and r["expires_in"] > 0, r
        assert r["base_url"] == f"https://127.0.0.1:{MOCK_PORT}", r
        r = daemon_request(sock, {"v": 1, "type": "ServiceTicket",
                                  "profile_id": "u5", "service": "leaderboards",
                                  "title": "bad/title"})
        assert not r["ok"] and r["error"] == "denied", r

        # Cancel flow.
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkStart", "profile_id": "default"})
        assert r["ok"], r
        r = daemon_request(sock, {"v": 1, "type": "AccountCancel"})
        assert r["ok"], r
        r = daemon_request(sock, {"v": 1, "type": "AccountLinkPoll"})
        assert r["ok"] and r["state"] in ("unlinked", "expired"), r

        game_end.close()
        print("daemon integration: OK")
    finally:
        if daemon:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
        if control:
            control.shutdown()
        mock.terminate()
        try:
            mock.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mock.kill()
        shutil.rmtree(tmp, ignore_errors=True)


def _try_discovery(ca_path):
    try:
        return mock_https(ca_path, "/realms/playos/.well-known/openid-configuration")
    except Exception:
        return False


def _poll_linked(sock):
    r = daemon_request(sock, {"v": 1, "type": "AccountLinkPoll"})
    return r if r.get("state") == "linked" else None


if __name__ == "__main__":
    main()
