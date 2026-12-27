#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NJIT DST Agent：把 .14 上的饥荒专用服务器接入官网统一中控。

- 出站 TLS 长连接 www.njit-fkcy.top:24443（njit-hub 网关）；
- 首次使用一次性注册码（enroll）换取本服务器长期 node token；
- 读取 DST 本地日志中的 [DST_CENTER] 事件（由 server-only Mod dst_center_bridge 输出）；
- 上报状态（分片 active、资源占用），执行中控下发的 server_commands。
"""
import asyncio
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import tarfile
import time
from collections import deque
from datetime import datetime

CONFIG_PATH = os.environ.get("DST_AGENT_CONFIG", "/etc/dst-agent/config.json")
QUEUE_PATH = os.environ.get("DST_AGENT_QUEUE", "/var/lib/dst-agent/queue.jsonl")
STATE_PATH = os.environ.get("DST_AGENT_STATE", "/var/lib/dst-agent/state.json")
VERSION = "dst-agent/1.1.2"
# 游戏内登录文件通道（与 Mod dst_center_bridge 2.0.0 约定）：
#   分片 save 目录下 njit_auth_req_<KU>（Mod 写请求）→ Agent 发送中控 → njit_auth_res_<KU>（Agent 写结果）
#   分片 save 目录下 njit_auth_list（Agent 写已绑定 KU 名单）
AUTH_REQ_PREFIX = "njit_auth_req_"
AUTH_RES_PREFIX = "njit_auth_res_"
AUTH_LIST_FILE = "njit_auth_list"
AUTH_REQUEST_TIMEOUT = 25.0
KU_FILE_RE = re.compile(r"^KU_[A-Za-z0-9_-]{2,64}$")
# DST TheSim:SetPersistentString 写出的 save 文件带 11 字节头 "KLEI     1 "，读时去掉、写时补上
DST_PERSIST_HEADER = "KLEI" + (" " * 5) + "1 "


def log(msg):
    print("[%s] %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg), flush=True)


def load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            value = json.load(f)
        return value if isinstance(value, type(default)) else default
    except Exception:
        return default


def save_json_atomic(path, value, mode=None):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    tmp = path + ".tmp-" + secrets.token_hex(4)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
    if mode is not None:
        os.chmod(tmp, mode)
    os.replace(tmp, path)


class Agent:
    def __init__(self):
        os.makedirs(os.path.dirname(QUEUE_PATH), exist_ok=True)
        self.config = load_json(CONFIG_PATH, {})
        self.state = load_json(STATE_PATH, {})
        self.offsets = self.state.get("offsets") if isinstance(self.state.get("offsets"), dict) else {}
        self.buffers = self.state.get("buffers") if isinstance(self.state.get("buffers"), dict) else {}
        self.queue = deque()
        self.queue_ids = set()
        self._load_queue()
        self.writer = None
        self.connected = False
        self.inflight = []
        self.inflight_at = 0.0
        self.auth_pending = {}
        self._auth_parse_warned = set()
        self.last_auth_sync = 0.0
        self._stop = asyncio.Event()
        self._tasks = []

    # ---------------- queue / state ----------------

    def _load_queue(self):
        try:
            with open(QUEUE_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except Exception:
                        continue
                    eid = str(ev.get("event_id") or "")
                    if not eid or eid in self.queue_ids:
                        continue
                    self.queue.append(ev)
                    self.queue_ids.add(eid)
        except FileNotFoundError:
            pass
        except Exception as exc:
            log("load queue failed: %s" % exc)

    def _persist_queue(self):
        os.makedirs(os.path.dirname(QUEUE_PATH), exist_ok=True)
        tmp = QUEUE_PATH + ".tmp-" + secrets.token_hex(4)
        with open(tmp, "w", encoding="utf-8") as f:
            for ev in self.queue:
                f.write(json.dumps(ev, ensure_ascii=False, separators=(",", ":")) + "\n")
        os.replace(tmp, QUEUE_PATH)

    def _save_state(self):
        self.state["offsets"] = self.offsets
        self.state["buffers"] = self.buffers
        save_json_atomic(STATE_PATH, self.state, 0o600)

    def _save_config(self):
        save_json_atomic(CONFIG_PATH, self.config, 0o600)

    def _enqueue(self, event):
        eid = str(event.get("event_id") or "")
        if not eid:
            event["event_id"] = eid = "ev_" + secrets.token_hex(10)
        if eid in self.queue_ids:
            return
        self.queue.append(event)
        self.queue_ids.add(eid)
        with open(QUEUE_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")

    # ---------------- log tail ----------------

    def tail_logs(self):
        paths = []
        for key in ("master_log", "caves_log"):
            p = self.config.get(key)
            if p:
                paths.append(p)
        for extra in self.config.get("log_files") or []:
            if isinstance(extra, str) and extra:
                paths.append(extra)
        changed = False
        for path in paths:
            try:
                st = os.stat(path)
            except OSError:
                continue
            offset = int(self.offsets.get(path, 0) or 0)
            if offset > st.st_size:
                offset = 0
            if st.st_size == offset:
                continue
            with open(path, "rb") as f:
                f.seek(offset)
                data = f.read(2 * 1024 * 1024)
            last_nl = data.rfind(b"\n")
            if last_nl < 0:
                continue
            chunk = data[:last_nl + 1]
            offset += len(chunk)
            self.offsets[path] = offset
            changed = True
            buf = str(self.buffers.get(path, "")) + chunk.decode("utf-8", "replace")
            lines = buf.split("\n")
            self.buffers[path] = lines.pop()
            for line in lines:
                idx = line.find("[DST_CENTER] ")
                if idx < 0:
                    continue
                raw = line[idx + len("[DST_CENTER] "):].strip()
                try:
                    ev = json.loads(raw)
                except Exception:
                    continue
                if not isinstance(ev, dict):
                    continue
                ev.setdefault("ts", time.time())
                ev["event_id"] = "ev_" + secrets.token_hex(10)
                self._enqueue(ev)
                log("event queued: %s %s %s" % (ev.get("event"), ev.get("name") or "", ev.get("userid") or ""))
        if changed:
            self._save_state()

    # ---------------- status / commands ----------------

    def _run(self, args, timeout=15):
        try:
            p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
            return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()
        except Exception as exc:
            return 1, "", str(exc)

    def service_names(self):
        services = self.config.get("services") if isinstance(self.config.get("services"), dict) else {}
        return services.get("master", "dst-master.service"), services.get("caves", "dst-caves.service")

    def collect_status(self):
        master, caves = self.service_names()
        states = {}
        for key, svc in (("master", master), ("caves", caves)):
            rc, out, _ = self._run(["systemctl", "is-active", svc])
            states[key] = out or ("active" if rc == 0 else "inactive")
        mem_available = None
        try:
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("MemAvailable:"):
                        mem_available = int(line.split()[1]) // 1024
                        break
        except Exception:
            pass
        try:
            load1 = os.getloadavg()[0]
        except Exception:
            load1 = None
        return {
            "agentVersion": VERSION, "states": states,
            "memAvailableMB": mem_available, "load1": load1,
            "serverId": self.config.get("server_id", ""), "updatedAt": time.time(),
        }

    def _tail_lines(self, path, n):
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                size = f.tell()
                f.seek(max(0, size - 200 * 1024))
                data = f.read().decode("utf-8", "replace")
            return "\n".join(data.splitlines()[-n:])
        except OSError as exc:
            return "(log unavailable: %s)" % exc

    def execute_command(self, action, params):
        params = params if isinstance(params, dict) else {}
        master, caves = self.service_names()
        target = str(params.get("target") or "all").lower()
        targets = [master, caves] if target == "all" else ([master] if target == "master" else [caves] if target == "caves" else [])
        if action in ("status", "ping"):
            return True, self.collect_status()
        if action in ("start", "stop", "restart"):
            if not targets:
                return False, {"error": "bad_target"}
            seq = list(reversed(targets)) if action in ("stop", "restart") else targets
            results = []
            for svc in seq:
                rc, out, err = self._run(["systemctl", action, svc], timeout=60)
                results.append({"service": svc, "rc": rc, "out": out[:2000], "err": err[:2000]})
            time.sleep(1.5)
            return all(r["rc"] == 0 for r in results), {"action": action, "results": results, "status": self.collect_status()}
        if action == "backup":
            return self._backup()
        if action == "logs":
            shard = str(params.get("shard") or "all").lower()
            try:
                n = max(1, min(500, int(params.get("lines") or 120)))
            except Exception:
                n = 120
            data = {}
            if shard in ("master", "all"):
                data["master"] = self._tail_lines(self.config.get("master_log", "/opt/dst/logs/master.log"), n)
            if shard in ("caves", "all"):
                data["caves"] = self._tail_lines(self.config.get("caves_log", "/opt/dst/logs/caves.log"), n)
            return True, data
        return False, {"error": "unsupported_action", "action": action}

    def _backup(self):
        backup_dir = self.config.get("backup_dir", "/opt/dst/backups")
        cluster_dir = self.config.get("cluster_dir", "/opt/dst/.klei/DoNotStarveTogether/Cluster_1")
        os.makedirs(backup_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        path = os.path.join(backup_dir, "dst-backup-%s.tar.gz" % stamp)
        try:
            with tarfile.open(path, "w:gz") as tar:
                for rel in ("cluster.ini", "Master/save", "Caves/save", "Master/server.ini", "Caves/server.ini",
                            "Master/modoverrides.lua", "Caves/modoverrides.lua",
                            "Master/worldgenoverride.lua", "Caves/worldgenoverride.lua"):
                    full = os.path.join(cluster_dir, rel)
                    if os.path.exists(full):
                        tar.add(full, arcname=rel)
            backups = sorted(
                [os.path.join(backup_dir, f) for f in os.listdir(backup_dir) if f.startswith("dst-backup-") and f.endswith(".tar.gz")],
                key=lambda p: os.path.getmtime(p), reverse=True,
            )
            for old in backups[10:]:
                try:
                    os.remove(old)
                except OSError:
                    pass
            return True, {"path": path, "size": os.path.getsize(path)}
        except Exception as exc:
            return False, {"error": str(exc), "path": path}

    # ---------------- 游戏内登录认证（Mod <-> 中控 文件通道） ----------------

    def shard_save_dirs(self):
        """DST 各分片 save 目录（TheSim:GetPersistentString 读写位置）。"""
        cluster_dir = self.config.get("cluster_dir") or "/opt/dst/.klei/DoNotStarveTogether/Cluster_1"
        return [
            ("Master", os.path.join(cluster_dir, "Master", "save")),
            ("Caves", os.path.join(cluster_dir, "Caves", "save")),
        ]

    def _write_dst_file(self, path, data):
        """写入 DST 分片 save 目录文件：属主改为 dst、权限 644，DST 进程可读可删。"""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = path + ".tmp-" + secrets.token_hex(4)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(DST_PERSIST_HEADER + data)
        os.chmod(tmp, 0o644)
        try:
            import pwd
            pw = pwd.getpwnam("dst")
            os.chown(tmp, pw.pw_uid, pw.pw_gid)
        except Exception:
            pass
        os.replace(tmp, path)

    def write_auth_list(self, identities, ts=None):
        if not isinstance(identities, list):
            return
        cleaned = [str(x).strip() for x in identities
                   if isinstance(x, str) and str(x).strip().startswith("KU_")]
        # 纯文本行格式（Mod 2.3.0 起）：每行一个已绑定 KU，避免 DST 自带 json.decode 兼容问题
        payload = "\n".join(cleaned) + ("\n" if cleaned else "")
        for _, save_dir in self.shard_save_dirs():
            try:
                self._write_dst_file(os.path.join(save_dir, AUTH_LIST_FILE), payload)
            except Exception as exc:
                log("write auth list failed: %s" % exc)

    def write_auth_result(self, shard, ku, result):
        if not KU_FILE_RE.fullmatch(str(ku or "")):
            return
        save_dir = self.shard_save_dirs()[0][1]
        for name, path in self.shard_save_dirs():
            if name.lower() == str(shard or "").lower():
                save_dir = path
                break
        def esc(value):
            text = str(value if value is not None else "")
            return text.replace("\\", "\\\\").replace("\n", "\\n").replace("\r", "\\r")

        # 行格式（Mod 2.3.0 起解析）：key=value，每行一项
        out = "req_id=%s\nok=%s\nerror=%s\nmessage=%s\n" % (
            esc(result.get("req_id")), "1" if result.get("ok") else "0",
            esc(result.get("error")), esc(result.get("message")),
        )
        self._write_dst_file(os.path.join(save_dir, AUTH_RES_PREFIX + ku), out)

    def finish_auth_request(self, item, result):
        self.auth_pending.pop(item.get("req_id"), None)
        result = dict(result or {})
        result["req_id"] = item.get("req_id", "")
        self.write_auth_result(item.get("shard"), item.get("ku"), result)
        log("auth result written: ku=%s ok=%s" % (item.get("ku"), bool(result.get("ok"))))

    def scan_auth_requests(self):
        """扫描 DST 分片 save 目录的 Mod 登录请求文件，返回待发给中控的 (req_id, payload) 列表。

        请求文件（含密码）读取后立即删除，不在磁盘长期保留、不写日志。
        """
        now = time.time()
        for req_id, item in list(self.auth_pending.items()):
            if now - float(item.get("sent_at") or now) > AUTH_REQUEST_TIMEOUT:
                try:
                    self.finish_auth_request(item, {
                        "ok": False, "error": "timeout",
                        "message": "认证服务响应超时，请稍后重试",
                    })
                except Exception as exc:
                    log("finish auth timeout failed: %s" % exc)
        out = []
        for shard, save_dir in self.shard_save_dirs():
            try:
                names = os.listdir(save_dir)
            except OSError:
                continue
            for name in names:
                if not name.startswith(AUTH_REQ_PREFIX):
                    continue
                path = os.path.join(save_dir, name)
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        raw = f.read(64 * 1024)
                except OSError:
                    continue
                text = raw
                brace = text.find("{")
                if brace > 0:
                    text = text[brace:]  # 跳过 DST persistent 文件头 "KLEI     1 "
                try:
                    req = json.loads(text)
                except Exception:
                    # Mod 可能仍在写入，下次再读；同一文件只提示一次（不记录文件内容）
                    if name not in self._auth_parse_warned:
                        self._auth_parse_warned.add(name)
                        log("auth request parse failed (will retry): %s" % name)
                    continue
                if not isinstance(req, dict):
                    continue
                req_id = str(req.get("req_id") or "").strip()[:128]
                ku = str(req.get("ku") or req.get("userid") or "").strip()
                try:
                    os.remove(path)
                except OSError:
                    pass
                if not req_id or not ku:
                    continue
                if req_id in self.auth_pending:
                    continue
                item = {"req_id": req_id, "ku": ku, "shard": shard, "sent_at": time.time()}
                if not KU_FILE_RE.fullmatch(ku):
                    try:
                        self.finish_auth_request(item, {"ok": False, "error": "bad_ku",
                                                        "message": "游戏身份格式无效"})
                    except Exception:
                        pass
                    continue
                self.auth_pending[req_id] = item
                if not self.connected:
                    try:
                        self.finish_auth_request(item, {"ok": False, "error": "hub_unavailable",
                                                        "message": "认证服务暂未连接，请稍后重试"})
                    except Exception:
                        pass
                    continue
                out.append((req_id, {
                    "ku": ku, "name": str(req.get("name") or "")[:100],
                    "account": str(req.get("account") or "")[:128],
                    "password": str(req.get("password") or "")[:128],
                    "totp": str(req.get("totp") or "")[:16],
                }))
        return out

    # ---------------- hub connection ----------------

    async def _send(self, obj):
        if self.writer is None or not self.connected:
            return False
        try:
            self.writer.write((json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
            await self.writer.drain()
            return True
        except Exception as exc:
            log("send failed: %s" % exc)
            self.connected = False
            return False

    async def _connect(self):
        host = self.config.get("hub_host", "www.njit-fkcy.top")
        port = int(self.config.get("hub_port", 24443))
        sni = self.config.get("hub_sni") or host
        ctx = ssl.create_default_context()
        if self.config.get("hub_ca"):
            ctx.load_verify_locations(self.config["hub_ca"])
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ctx, server_hostname=sni), timeout=20
        )
        self.writer = writer
        hello = {
            "v": 1, "type": "hello", "nodeId": self.config.get("server_id", ""),
            "agent": VERSION,
            "capabilities": self.config.get("capabilities") or ["activity", "command", "status"],
            "meta": {
                "agent": VERSION,
                "games": ["dst"],
                "shards": ["Master", "Caves"],
            },
        }
        token = str(self.config.get("token") or "").strip()
        if token:
            hello["token"] = token
        elif self.config.get("enroll_code"):
            hello["enroll"] = str(self.config.get("enroll_code")).strip()
        else:
            raise RuntimeError("no token or enroll_code configured")
        writer.write((json.dumps(hello, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
        await writer.drain()
        return reader

    async def _reader_loop(self, reader):
        while not self._stop.is_set():
            line = await reader.readline()
            if not line:
                raise ConnectionError("hub closed connection")
            try:
                msg = json.loads(line.decode("utf-8", "replace"))
            except Exception:
                continue
            mtype = msg.get("type")
            if mtype == "welcome":
                if msg.get("token"):
                    self.config["token"] = str(msg["token"])
                    self.config["enroll_code"] = ""
                    self._save_config()
                    log("enrollment completed, token saved")
                self.connected = True
                self.inflight = []
                self.last_auth_sync = 0.0
                log("hub connected: node=%s channels=%s" % (msg.get("nodeId"), msg.get("channels")))
                asyncio.create_task(self._send_status())
            elif mtype == "ping":
                await self._send({"v": 1, "type": "pong", "ts": int(time.time() * 1000)})
            elif mtype == "event_ack":
                acked = set(str(x) for x in (msg.get("ids") or []))
                if acked:
                    remaining = deque()
                    for ev in self.queue:
                        if str(ev.get("event_id")) in acked:
                            self.queue_ids.discard(str(ev.get("event_id")))
                        else:
                            remaining.append(ev)
                    self.queue = remaining
                    self._persist_queue()
                self.inflight = []
            elif mtype == "command":
                asyncio.create_task(self._handle_command(msg))
            elif mtype == "auth_result":
                req_id = str(msg.get("req_id") or "").strip()
                item = self.auth_pending.pop(req_id, None)
                if item is not None:
                    identities = msg.get("identities")
                    if msg.get("ok") and isinstance(identities, list):
                        self.write_auth_list(identities, msg.get("ts"))
                    try:
                        self.finish_auth_request(item, msg)
                    except Exception as exc:
                        log("write auth result failed: %s" % exc)
            elif mtype == "auth_list":
                identities = msg.get("identities") if isinstance(msg.get("identities"), list) else []
                self.write_auth_list(identities, msg.get("ts"))
            elif mtype == "error":
                raise ConnectionError("hub error: %s %s" % (msg.get("code"), msg.get("message")))

    async def _send_status(self):
        await self._send({"v": 1, "type": "status", "status": await asyncio.to_thread(self.collect_status)})

    async def _handle_command(self, msg):
        cid = msg.get("id")
        action = str(msg.get("action") or "")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        log("command received: #%s %s" % (cid, action))
        try:
            ok, result = await asyncio.to_thread(self.execute_command, action, params)
        except Exception as exc:
            ok, result = False, {"error": str(exc)}
        await self._send({"v": 1, "type": "command_result", "id": cid, "ok": bool(ok), "result": result})

    async def _sender_loop(self):
        while not self._stop.is_set():
            await asyncio.sleep(1.0)
            if not self.connected or not self.queue:
                continue
            now = time.monotonic()
            if self.inflight and now - self.inflight_at < 8:
                continue
            batch = []
            for ev in self.queue:
                batch.append(ev)
                if len(batch) >= 80:
                    break
            self.inflight = [str(ev.get("event_id")) for ev in batch]
            self.inflight_at = now
            ok = await self._send({"v": 1, "type": "event", "events": batch})
            if ok:
                log("events sent: %d" % len(batch))

    async def _status_loop(self):
        while not self._stop.is_set():
            await asyncio.sleep(15)
            if self.connected:
                await self._send_status()

    async def _auth_loop(self):
        """轮询 Mod 登录请求文件并转发中控；顺带每 10 秒同步一次已绑定 KU 名单。"""
        while not self._stop.is_set():
            await asyncio.sleep(0.5)
            try:
                batch = self.scan_auth_requests()
            except Exception as exc:
                log("auth scan error: %s" % exc)
                batch = []
            for req_id, payload in batch:
                ok = await self._send({"v": 1, "type": "auth_request",
                                       "req_id": req_id, "payload": payload})
                if not ok:
                    item = self.auth_pending.pop(req_id, None)
                    if item is not None:
                        try:
                            self.finish_auth_request(item, {
                                "ok": False, "error": "hub_unavailable",
                                "message": "认证服务连接中断，请稍后重试",
                            })
                        except Exception:
                            pass
                else:
                    log("auth request sent: ku=%s req=%s" % (payload.get("ku"), req_id))
            if self.connected and time.monotonic() - self.last_auth_sync >= 10:
                self.last_auth_sync = time.monotonic()
                await self._send({"v": 1, "type": "auth_sync"})

    async def run_session(self):
        reader = await self._connect()
        self._tasks = []
        try:
            await self._reader_loop(reader)
        finally:
            self.connected = False
            for task in self._tasks:
                task.cancel()
            try:
                self.writer.close()
                await self.writer.wait_closed()
            except Exception:
                pass
            self.writer = None

    async def run(self):
        sender = asyncio.create_task(self._sender_loop())
        status = asyncio.create_task(self._status_loop())
        auth = asyncio.create_task(self._auth_loop())
        backoff = 3
        try:
            while not self._stop.is_set():
                try:
                    await self.run_session()
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    log("connection error: %s" % exc)
                await asyncio.sleep(backoff)
                backoff = min(60, backoff * 2)
                # 有成功连接后重置退避（通过 connected 标志判断）
                if self.config.get("token"):
                    backoff = min(backoff, 15)
        finally:
            sender.cancel()
            status.cancel()
            auth.cancel()


async def primary():
    agent = Agent()
    tail_task = asyncio.create_task(_tail_loop(agent))
    try:
        await agent.run()
    finally:
        tail_task.cancel()


async def _tail_loop(agent):
    while True:
        await asyncio.sleep(0.7)
        try:
            agent.tail_logs()
        except Exception as exc:
            log("tail error: %s" % exc)


if __name__ == "__main__":
    try:
        asyncio.run(primary())
    except KeyboardInterrupt:
        pass
