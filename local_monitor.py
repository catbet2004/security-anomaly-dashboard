import glob
import json
import logging
import os
import platform
import re
import socket
import subprocess
import threading
from contextlib import closing
from datetime import datetime
from ipaddress import ip_address as parse_ip_address

import pandas as pd

from net_logs import auth_log
from store_events import get_connection, get_last_event_id, save_last_event_id, save_security_event


logger = logging.getLogger(__name__)
WINDOWS_BATCH_SIZE = 256
WINDOWS_SECURITY_CHANNEL = "Security"
WINDOWS_VPN_CHANNEL = "Microsoft-Windows-RasClient/Operational"
ISO_PREFIX = re.compile(
    r"^\s*(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:\s?(?:Z|[+-]\d{2}:?\d{2}))?)(?=\s|$)"
)
SYSLOG_PREFIX = re.compile(r"^\s*([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})(?=\s|$)")
BLOCK_ACTION = r"\b(?:block(?:ed)?|deny|denied|drop(?:ped)?)\b"
BLOCK_OUTCOME = re.compile(BLOCK_ACTION, re.I)
DIRECTION_NAMES = {
    "in": "inbound", "inbound": "inbound", "out": "outbound", "outbound": "outbound",
    "forward": "forwarded", "forwarded": "forwarded", "%%14592": "inbound", "%%14593": "outbound",
}
VPN_MARKER = re.compile(
    r"\b(?:vpn|openvpn|wireguard|wg-quick|ipsec|strongswan|nesessionmanager|networkextension|rasclient|tunnel)\b", re.I
)
VPN_AUTH_FAILURE = re.compile(
    r"\b(?:AUTH_FAILED|(?:authentication|auth|login|logon)\s*[:=]?\s*(?:has\s+)?(?:failed|failure|denied|rejected)"
    r"|(?:failed|unsuccessful)\s+(?:vpn\s+)?(?:authentication|login|logon))\b", re.I
)
VPN_AUTH_SUCCESS = re.compile(
    r"\b(?:(?:authentication|auth|login|logon)\s*[:=]?\s*(?:has\s+)?(?:succeeded|successful|success|accepted)"
    r"|successfully\s+authenticated|successful\s+(?:vpn\s+)?(?:authentication|login|logon))\b", re.I
)
NEGATED_PREFIX = re.compile(
    r"\b(?:no|not|never|without|neither|nor|(?:did|was|were|is|are|has|have)n['’]t)\b(?:[ \t]+[\w-]+){0,4}[ \t]*$", re.I
)
NEGATED_SUFFIX = re.compile(
    r"^\s+(?:(?:was|were|is|are|has been|have been)\s+)?(?:not|never)\s+(?:confirmed|observed|detected|recorded|reported|seen)\b", re.I
)
VPN_AUTH_UNCONFIRMED = re.compile(
    r"\b(?:(?:authentication|auth|login|logon)\s+(?:(?:was|is|has been|had been)\s+)?(?:not|never)\s+"
    r"(?:successful|accepted|confirmed|attempted|performed)|(?:not|never)\s+(?:yet\s+)?authenticated)\b", re.I
)
VPN_DISCONNECTED = re.compile(r"\b(?:disconnected|disconnect|tunnel down)\b", re.I)
VPN_CONNECTION_FAILED = re.compile(
    r"\b(?:connection failed|tunnel failed|failed to connect|connection denied|failed (?:vpn )?(?:connection|tunnel))\b", re.I
)
VPN_CONNECTED = re.compile(r"\b(?:connected|connection established|tunnel established)\b", re.I)


def _affirmed(pattern, message):
    """Do not read a denied or unconfirmed outcome as an observed event."""
    return any(not NEGATED_PREFIX.search(message[:match.start()]) and
               not NEGATED_SUFFIX.match(message[match.end():]) for match in pattern.finditer(message))


def _canonical_ip(value):
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip().rstrip(",;")
    if value.startswith("["):
        endpoint = re.fullmatch(r"\[([^\]]+)\](?::[0-9]+)?", value)
        if not endpoint:
            return None
        value = endpoint.group(1)
    elif value.count(":") == 1 and "." in value:
        host, port = value.rsplit(":", 1)
        if port.isdecimal():
            value = host
    try:
        return str(parse_ip_address(value))
    except ValueError:
        return None


def _labeled_ip(message, patterns):
    for pattern in patterns:
        for match in re.finditer(pattern + r"([^\s,;()]+)", message, re.I):
            if ip := _canonical_ip(match.group(1)):
                return ip
    return None


def _firewall_direction(message):
    explicit = [match[1].lower() for match in re.finditer(r"\b(?:direction|dir)\s*[:=]\s*(inbound|outbound|forwarded|forward|in|out)\b", message, re.I)]
    if not explicit:
        explicit = [match[1].lower() for match in re.finditer(BLOCK_ACTION + r"\s+(inbound|outbound|(?:in|out)(?=\s+on\b))\b", message, re.I)]
    if explicit:
        directions = {DIRECTION_NAMES[value] for value in explicit}
        return directions.pop() if len(directions) == 1 else None
    # Netfilter logs include both interface fields, with the unused side left blank.
    interfaces = {match[1].upper(): match[2] for match in re.finditer(r"\b(IN|OUT)=([^\s]*)", message, re.I)}
    if set(interfaces) == {"IN", "OUT"}:
        if interfaces["IN"] and interfaces["OUT"]:
            return "forwarded"
        if interfaces["IN"]:
            return "inbound"
        if interfaces["OUT"]:
            return "outbound"
    return None


def _port(value):
    if isinstance(value, (str, int)) and re.fullmatch(r"[0-9]{1,5}", str(value)):
        port = int(value)
        if 1 <= port <= 65535:
            return port
    return None


def _text_time(message):
    if match := ISO_PREFIX.match(message):
        return {"timestamp": match[1], "source_timestamp": match[1]}
    # RFC 3164 timestamps lack a year and offset; don't turn replayed records into today's events.
    match = SYSLOG_PREFIX.match(message)
    return {"timestamp": None, "source_timestamp": match[1] if match else None}


def _apache_time(raw):
    try:
        return datetime.strptime(raw, "%d/%b/%Y:%H:%M:%S %z").isoformat() if raw else None
    except ValueError:
        return None


def _journal_time(raw):
    if isinstance(raw, (str, int)) and re.fullmatch(r"[0-9]{1,18}", str(raw)):
        try:
            return pd.Timestamp(int(raw), unit="us", tz="UTC").isoformat()
        except (ValueError, OverflowError):
            pass
    return None


def _windows_metadata(record):
    raw_time = record.get("TimeCreated")
    return {
        "timestamp": raw_time, "source_timestamp": raw_time, "recording_source": record.get("Channel"),
        "affected_host": record.get("Computer"), "windows_record_id": record.get("RecordId"),
        "windows_event_id": record.get("Id"),
    }


def _windows_anchor(record_id, timestamp):
    if not record_id or not timestamp:
        return None
    try:
        stamp = pd.Timestamp(timestamp)
        if pd.notna(stamp) and stamp.tzinfo is not None:
            return record_id, stamp.tz_convert("UTC")
    except (TypeError, ValueError, OverflowError):
        pass
    return None


def _windows_reset_reason(snapshot, cursor, anchor, creation_ticks):
    latest = snapshot["latest_record_id"]
    current_creation = snapshot.get("creation_ticks")
    if latest is not None and (type(latest) is not int or latest <= 0):
        raise ValueError("Invalid Windows channel head RecordId")
    if current_creation is not None and (type(current_creation) is not int or current_creation <= 0):
        raise ValueError("Invalid Windows log file creation time")
    if creation_ticks and current_creation and creation_ticks != current_creation:
        return "the log file was recreated"
    if cursor and (latest is None or latest < cursor):
        return "the channel is empty or its newest record ID is below the checkpoint"
    if anchor and (observed := _windows_anchor(anchor[0], snapshot.get("anchor_time"))) and observed != anchor:
        return f"record ID {anchor[0]} was reused with a different timestamp"
    return None


def _web_status(value):
    if not isinstance(value, (str, int)) or not re.fullmatch(r"[1-5][0-9]{2}", str(value)):
        return None, None
    code = int(value)
    return code, {1: "informational", 2: "http_success", 3: "redirect", 4: "client_error", 5: "server_error"}[code // 100]


class LocalLogMonitor:
    def __init__(self):
        self.events = []
        self.lock = threading.Lock()
        self.running = False
        self._stop_event = threading.Event()
        self.processes = []
        self.monitor_threads = []
        self.collector_host = socket.gethostname()

    def start_monitor(self):
        with self.lock:
            if self.running:
                return
            if any(thread.is_alive() for thread in self.monitor_threads):
                logger.warning("Previous local monitor threads are still stopping")
                return
            self.running = True
            self._stop_event.clear()
        self.listen()

    def listen(self):
        system = platform.system()
        monitors = {
            "Darwin": (self.listen_macos, self.macos_firewall, self.macos_vpn, self.macos_web),
            "Linux": (self.monitor_linux, self.linux_firewall, self.linux_vpn, self.linux_web),
            "Windows": (self.monitor_windows, self.windows_web, self.windows_vpn),
        }.get(system)
        if not monitors:
            logger.warning("Local monitoring is not supported for %s", system)
            self.running = False
            return
        logger.info("Starting local security monitoring on %s", system)
        with self.lock:
            if not self.running:
                return
            self.monitor_threads = []
            for monitor in monitors:
                thread = threading.Thread(target=monitor, name=monitor.__name__, daemon=True)
                self.monitor_threads.append(thread)
                thread.start()

    def save_event(self, event):
        event = {
            **event,
            "timestamp": event.get("timestamp"),  # Explicit None prevents the store from substituting ingestion time.
            "ingested_at": pd.Timestamp.now(tz="UTC").isoformat(),
            "log_source": "local",
            "collector_host": self.collector_host,
            "affected_host": event.get("affected_host") or self.collector_host,
            "recording_source": event.get("recording_source") or "local",
            "source_ip": _canonical_ip(event.get("ip_address")),
        }
        save_security_event(event)
        with self.lock:
            self.events.append(event)

    def _spawn(self, command):
        with self.lock:
            if self._stop_event.is_set():
                return None
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       encoding="utf-8", errors="replace", bufsize=1)
            self.processes.append(process)
            return process

    def _forget(self, process):
        with self.lock:
            if process in self.processes:
                self.processes.remove(process)

    @staticmethod
    def _stop_process(process):
        try:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            logger.exception("Could not stop a local collector subprocess")

    @staticmethod
    def _log_stderr(stream, name):
        for line in stream:
            if line.strip():
                logger.warning("%s: %s", name, line.strip())

    def stream_command(self, command, handler, name):
        process = None
        stderr_thread = None
        try:
            process = self._spawn(command)
            if process is None:
                return False
            stderr_thread = threading.Thread(target=self._log_stderr, args=(process.stderr, name), daemon=True)
            stderr_thread.start()
            for line in process.stdout:
                if not self.running:
                    break
                message = line.strip()
                if not message:
                    continue
                try:
                    handler(message)
                except Exception:
                    logger.exception("%s could not process a log entry", name)
            if self.running:
                code = process.wait(timeout=2)
                logger.warning("%s stream ended (exit %s)", name, code)
                return False
            return True
        except (OSError, subprocess.SubprocessError):
            logger.exception("%s could not read its log source", name)
            return False
        finally:
            if process is not None:
                self._stop_process(process)
                if stderr_thread is not None:
                    stderr_thread.join(timeout=2)
                if stderr_thread is None or not stderr_thread.is_alive():
                    process.stderr.close()
                process.stdout.close()
                self._forget(process)

    def _record_context(self, message, metadata, source):
        return {**_text_time(message), "recording_source": source, **(metadata or {}), "raw_message": message}

    def _journal_message(self, line, handler):
        record = json.loads(line)
        message = record.get("MESSAGE")
        if not isinstance(message, str):
            logger.warning("Ignoring a journal record without a text MESSAGE")
            return
        raw_time = record.get("_SOURCE_REALTIME_TIMESTAMP") or record.get("__REALTIME_TIMESTAMP")
        metadata = {"recording_source": "systemd-journal", "affected_host": record.get("_HOSTNAME"), "journal_cursor": record.get("__CURSOR")}
        if raw_time is not None:
            metadata.update(timestamp=_journal_time(raw_time), source_timestamp=str(raw_time))
        handler(message, metadata=metadata)

    def log_message(self, message, *, metadata=None):
        event = auth_log(message, None)
        if event is not None:
            source = _canonical_ip(event.get("ip_address"))
            if source is not None:
                self.save_event({**event, "ip_address": source, **self._record_context(message, metadata, "local-ssh")})

    def parse_firewall(self, message, *, metadata=None):
        if not _affirmed(BLOCK_OUTCOME, message):
            return
        source = _labeled_ip(message, (r"\bSRC\s*=\s*", r"\bfrom\s+"))
        destination = _labeled_ip(message, (r"\bDST\s*=\s*", r"\bto\s+", r"->\s*"))
        if source is None:
            source = _labeled_ip(message, (BLOCK_ACTION + r"\s+(?:(?:tcp|udp|icmp)\s+)?(?=[^\s,;()]+\s+(?:to\b|->))",))
        port_match = re.search(r"\b(?:DPT|DSTPORT)\s*[=:]\s*([0-9]+)\b", message, re.I)
        has_tuple = re.search(r"\bSRC\s*=", message, re.I) and (destination or port_match or re.search(r"\bPROTO\s*=", message, re.I))
        network_terms = re.search(r"\b(?:tcp|udp|icmp|icmpv6|packet|traffic|connection|firewall|ufw|socketfilterfw)\b", message, re.I)
        if not (has_tuple or (source and destination and network_terms)):
            return
        self.save_event({
            **self._record_context(message, metadata, "local-firewall"),
            "event_type": "firewall_block", "username": None, "status": "blocked",
            "ip_address": source, "destination_ip": destination, "direction": _firewall_direction(message),
            "destination_port": _port(port_match[1]) if port_match else None,
        })

    def web_message(self, message, *, metadata=None):
        match = re.search(
            r'(?<!\S)(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+'
            r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[0-9.]+)?"\s+(?P<status>[0-9]{3})(?=\s|$)',
            message,
        ) or re.search(
            r'(?<!\S)(?P<ip>\S+)\s+-?\s*(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?P<status>[0-9]{3})(?=\s|$)',
            message, re.I,
        )
        if not match:
            return
        fields = match.groupdict()
        address = _canonical_ip(fields["ip"])
        code, status = _web_status(fields["status"])
        if address is None or code is None:
            return
        event = self._record_context(message, metadata, "local-web")
        if raw_time := fields.get("time"):
            event.update(timestamp=_apache_time(raw_time), source_timestamp=raw_time)
        self.save_event({
            **event, "event_type": "web_request", "username": None, "ip_address": address,
            "http_method": fields["method"].upper(), "path": fields.get("path"), "status_code": code, "status": status,
        })

    def vpn_message(self, message, *, metadata=None):
        if not VPN_MARKER.search(message) and not (metadata or {}).get("recording_source") == WINDOWS_VPN_CHANNEL:
            return
        auth_failed = _affirmed(VPN_AUTH_FAILURE, message)
        auth_succeeded = _affirmed(VPN_AUTH_SUCCESS, message)
        if auth_failed != auth_succeeded:
            event_type, status = "vpn_login", "failed" if auth_failed else "success"
        elif _affirmed(VPN_DISCONNECTED, message):
            event_type, status = "vpn_event", "disconnected"
        elif _affirmed(VPN_CONNECTION_FAILED, message):
            event_type, status = "vpn_event", "connection_failed"
        elif _affirmed(VPN_CONNECTED, message):
            event_type, status = "vpn_event", "connected"
        elif VPN_AUTH_FAILURE.search(message) or VPN_AUTH_SUCCESS.search(message) or VPN_AUTH_UNCONFIRMED.search(message):
            event_type, status = "vpn_event", "authentication_unconfirmed"
        else:
            return
        source = _labeled_ip(message, (
            r"\b(?:remote|peer|client)[ _-]?(?:ip(?:[ _-]?address)?|addr(?:ess)?|endpoint)\s*(?:[=:]\s*|\s+)",
            r"\b(?:remote|peer|client)\s*(?:[=:]\s*|\s+)", r"\bfrom\s+",
        ))
        # Only capture explicitly labeled users (not 'authentication failed for peer ...').
        user = re.search(r"\b(?:user(?:name)?\s*[:=]\s*|user\s+|(?:auth(?:entication)?|login)\s+(?:failed|successful)\s+for\s+)([\w.@-]+)\b", message, re.I)
        username = user[1] if user and user[1].lower() not in {"peer", "client", "remote", "tunnel"} else None
        self.save_event({
            **self._record_context(message, metadata, "local-vpn"), "event_type": event_type,
            "username": username, "status": status, "ip_address": source,
        })

    @staticmethod
    def _latest_log(paths):
        for pattern in paths:
            if matches := glob.glob(pattern):
                return max(matches, key=os.path.getmtime)
        return None

    def _tail_file(self, path, handler, *, header=None):
        logger.info("Monitoring local log %s", path)
        try:
            with open(path, encoding="utf-8", errors="replace") as source:
                if header is not None:
                    for _ in range(100):
                        line = source.readline()
                        if not line:
                            break
                        header(line.strip())
                source.seek(0, os.SEEK_END)
                while self.running:
                    line = source.readline()
                    if not line:
                        self._stop_event.wait(.5)
                        continue
                    try:
                        handler(line.strip())
                    except Exception:
                        logger.exception("Could not process a record from %s", path)
        except OSError:
            logger.exception("Could not read local log %s", path)

    def monitor_web(self, paths):
        path = self._latest_log(paths)
        if path is None:
            logger.warning("No supported local web access log was found")
            return
        self._tail_file(path, lambda line: self.web_message(line, metadata={"recording_source": path}))

    def _macos_stream(self, predicate, handler, name):
        self.stream_command(
            ["/usr/bin/log", "stream", "--style", "syslog", "--predicate", predicate],
            lambda line: handler(line, metadata={"recording_source": name}), name,
        )

    def listen_macos(self):
        self._macos_stream('process=="sshd"', self.log_message, "macOS SSH")

    def macos_firewall(self):
        self._macos_stream('process=="socketfilterfw" OR subsystem CONTAINS[c] "alf"', self.parse_firewall, "macOS firewall")

    def macos_web(self):
        self.monitor_web(["/var/log/apache2/access_log", "/opt/homebrew/var/log/nginx/access.log", "/usr/local/var/log/nginx/access.log"])

    def macos_vpn(self):
        self._macos_stream('process=="nesessionmanager" OR process=="neagent" OR subsystem CONTAINS[c] "NetworkExtension"', self.vpn_message, "macOS VPN")

    def _linux_stream(self, handler, name, *filters):
        return self.stream_command(["journalctl", "-f", "-n", "0", "-o", "json", *filters],
                                   lambda line: self._journal_message(line, handler), name)

    def monitor_linux(self):
        if not self._linux_stream(self.log_message, "Linux SSH", "_COMM=sshd") and self.running:
            self.monitor_linux_auth_file()

    def monitor_linux_auth_file(self):
        path = "/var/log/auth.log"
        self.stream_command(["tail", "-n", "0", "-F", path],
                            lambda line: self.log_message(line, metadata={"recording_source": path}), "Linux auth.log")

    def linux_firewall(self):
        self._linux_stream(self.parse_firewall, "Linux firewall", "-k")

    def linux_web(self):
        self.monitor_web(["/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/httpd/access_log"])

    def linux_vpn(self):
        self._linux_stream(self.vpn_message, "Linux VPN")

    def _windows_security_event(self, record, metadata):
        event_id = record.get("Id")
        if event_id in (4624, 4625):
            address = _canonical_ip(record.get("IpAddress"))
            if address is None or parse_ip_address(address).is_loopback:
                return
            self.save_event({**metadata, "event_type": "windows_login", "ip_address": address,
                             "username": record.get("TargetUserName") or None,
                             "status": "success" if event_id == 4624 else "failed"})
        elif event_id == 5157:
            self.save_event({
                **metadata, "event_type": "firewall_block", "username": None, "status": "blocked",
                "ip_address": _canonical_ip(record.get("SourceAddress")), "destination_ip": _canonical_ip(record.get("DestAddress")),
                "source_port": _port(record.get("SourcePort")), "destination_port": _port(record.get("DestPort")),
                "application": record.get("Application"),
                "direction": DIRECTION_NAMES.get(str(record.get("Direction", "")).strip().lower()),
            })

    def _windows_vpn_event(self, record, metadata):
        if isinstance(record.get("Message"), str):
            self.vpn_message(record["Message"], metadata=metadata)

    def _windows_checkpoint(self, key, *, include_anchor=False):
        persisted = get_last_event_id(key) or 0
        # Only recover records from the same host, channel and log generation.
        with closing(get_connection()) as connection:
            stored_id, timestamp = connection.execute("""
                SELECT CAST(json_extract(payload, '$.windows_record_id') AS INTEGER) AS record_id, timestamp_utc
                FROM (
                    SELECT CASE WHEN json_valid(event_data) THEN event_data ELSE '{}' END AS payload, timestamp_utc
                    FROM security_events WHERE log_source = 'local'
                )
                WHERE json_extract(payload, '$.windows_checkpoint_key') = ?
                ORDER BY record_id DESC LIMIT 1
            """, (key,)).fetchone() or (0, None)
        recovered = max(persisted, stored_id or 0)
        if recovered > persisted:
            save_last_event_id(recovered, key)
        return (recovered, _windows_anchor(stored_id, timestamp)) if include_anchor else recovered

    def _poll_windows(self, channel, query, handler):
        base_key = f"local-windows:{self.collector_host.casefold()}:{channel}"
        generation_key = f"{base_key}:generation"
        cursor = None
        while self.running:
            try:
                if cursor is None:
                    generation = get_last_event_id(generation_key) or 0
                    key = f"{base_key}:epoch:{generation}" if generation else base_key
                    cursor, anchor = self._windows_checkpoint(key, include_anchor=True)
                    creation_key = f"{key}:creation"
                    creation_ticks = get_last_event_id(creation_key)
                previous = cursor
                snapshot, records = query(cursor, snapshot=True, anchor_id=anchor[0] if anchor else None)
                if not self.running:
                    break
                reason = _windows_reset_reason(snapshot, cursor, anchor, creation_ticks)
                if reason:
                    logger.warning("Resetting checkpoint for Windows channel %s: %s", channel, reason)
                    save_last_event_id(generation + 1, generation_key)
                    cursor = None
                    continue  # Discard the old-cursor query and reread from ID 0 under the new generation.
                if not creation_ticks and snapshot.get("creation_ticks"):
                    creation_ticks = snapshot["creation_ticks"]
                    save_last_event_id(creation_ticks, creation_key)
                for record in records:
                    if not self.running:
                        break
                    record_id = record["RecordId"]
                    if type(record_id) is not int or record_id <= 0:
                        raise ValueError("Invalid Windows RecordId")
                    if record_id <= cursor:
                        continue
                    handler(record, {**_windows_metadata(record), "recording_source": record.get("Channel") or channel,
                                     "windows_checkpoint_key": key, "windows_log_generation": generation})
                    cursor = record_id
                    anchor = _windows_anchor(record_id, record.get("TimeCreated")) or anchor
                if cursor != previous:
                    save_last_event_id(cursor, key)
                if len(records) == WINDOWS_BATCH_SIZE and cursor > previous:
                    continue  # Drain the backlog before waiting for the next poll.
            except Exception:
                if self.running:
                    logger.exception("Windows collection failed for %s", channel)
                cursor = None
            self._stop_event.wait(2)

    def monitor_windows(self):
        self._poll_windows(WINDOWS_SECURITY_CHANNEL, self.windows_events, self._windows_security_event)

    def windows_vpn(self):
        self._poll_windows(WINDOWS_VPN_CHANNEL, self.windows_vpn_events, self._windows_vpn_event)

    def windows_events(self, after_id=0, *, snapshot=False, anchor_id=None):
        return self._windows_records(WINDOWS_SECURITY_CHANNEL, after_id, security=True, snapshot=snapshot, anchor_id=anchor_id)

    def windows_vpn_events(self, after_id=0, *, snapshot=False, anchor_id=None):
        return self._windows_records(WINDOWS_VPN_CHANNEL, after_id, snapshot=snapshot, anchor_id=anchor_id)

    def _windows_records(self, channel, after_id, *, security=False, snapshot=False, anchor_id=None):
        event_filter = " and (EventID=4624 or EventID=4625 or EventID=5157)" if security else ""
        xpath = f"*[System[(EventRecordID > {int(after_id)}){event_filter}]]"
        preamble = ""
        if snapshot:
            anchor_query = ""
            if anchor_id is not None:
                anchor_query = f"$anchor = Read-WinEvents @{{LogName = '{channel}'; FilterXPath = '*[System[EventRecordID = {int(anchor_id)}]]'; MaxEvents = 1}}"
            preamble = f"""
$latest = Read-WinEvents @{{LogName = '{channel}'; MaxEvents = 1}}
$anchor = $null
{anchor_query}
$creation = $null
try {{
    $config = Get-WinEvent -ListLog '{channel}' -ErrorAction Stop
    $path = [Environment]::ExpandEnvironmentVariables($config.LogFilePath)
    $creation = (Get-Item -LiteralPath $path -ErrorAction Stop).CreationTimeUtc.Ticks
}} catch {{
    # Some collectors can read the channel but cannot inspect its backing file.
}}
[PSCustomObject]@{{
    snapshot = $true
    latest_record_id = $latest.RecordId
    anchor_time = (Format-EventTime $anchor)
    creation_ticks = $creation
}} | ConvertTo-Json -Compress
"""
        script = f"""
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
function Read-WinEvents($options) {{
    try {{ Get-WinEvent @options -ErrorAction Stop }} catch {{
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') {{ throw }}
    }}
}}
function Format-EventTime($record) {{
    if ($null -ne $record.TimeCreated) {{ $record.TimeCreated.ToUniversalTime().ToString('o') }}
}}
{preamble}
$events = Read-WinEvents @{{LogName = '{channel}'; FilterXPath = '{xpath}'; Oldest = $true; MaxEvents = {WINDOWS_BATCH_SIZE}}}
foreach ($event in $events) {{
    $xml = [xml]$event.ToXml()
    $values = @{{}}
    foreach ($item in $xml.Event.EventData.Data) {{ if ($item.Name) {{ $values[$item.Name] = $item.'#text' }} }}
    $message = if ('{channel}' -ne 'Security') {{ $event.Message }} else {{ $null }}
    [PSCustomObject]@{{
        RecordId = $event.RecordId
        Id = $event.Id
        TimeCreated = (Format-EventTime $event)
        Channel = $event.LogName
        Computer = $event.MachineName
        Message = $message
        TargetUserName = $values['TargetUserName']
        IpAddress = $values['IpAddress']
        SourceAddress = $values['SourceAddress']
        SourcePort = $values['SourcePort']
        DestAddress = $values['DestAddress']
        DestPort = $values['DestPort']
        Direction = $values['Direction']
        Application = $values['Application']
    }} | ConvertTo-Json -Compress
}}
"""
        process = self._spawn(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])
        if process is None:
            return (None, []) if snapshot else []
        try:
            stdout, stderr = process.communicate(timeout=10)
            if stderr and not self._stop_event.is_set():
                logger.warning("Windows event source %s: %s", channel, stderr.strip())
            if process.returncode:
                raise subprocess.CalledProcessError(process.returncode, "Get-WinEvent")
            rows = [json.loads(line) for line in stdout.splitlines() if line.strip()]
            if not snapshot:
                return rows
            if not rows or rows[0].get("snapshot") is not True:
                raise ValueError("Windows channel snapshot is missing")
            return rows[0], rows[1:]
        finally:
            self._stop_process(process)
            self._forget(process)

    def _iis_event(self, row, *, path=None, raw_message=None):
        address = _canonical_ip(row.get("c-ip"))
        code, status = _web_status(row.get("sc-status"))
        method = row.get("cs-method")
        if address is None or code is None or not method or method == "-":
            return
        date, clock = row.get("date"), row.get("time")
        raw_time = f"{date} {clock}" if date and clock else None
        timestamp = f"{date}T{clock}Z" if raw_time else None
        target_path = row.get("cs-uri-stem")
        self.save_event({
            "timestamp": timestamp, "source_timestamp": raw_time, "recording_source": path or "IIS",
            "event_type": "web_request", "username": None, "ip_address": address, "http_method": method.upper(),
            "path": target_path if target_path != "-" else None, "status_code": code, "status": status,
            "destination_ip": _canonical_ip(row.get("s-ip")), "raw_message": raw_message,
        })

    def windows_web(self):
        path = self._latest_log([r"C:\inetpub\logs\LogFiles\W3SVC*\u_ex*.log"])
        if path is None:
            logger.warning("No local IIS access log was found")
            return
        fields = []

        def header(line):
            if line.startswith("#Fields:"):
                fields[:] = line.removeprefix("#Fields:").split()

        def record(line):
            if line.startswith("#"):
                header(line)
            elif fields and len(values := line.split()) == len(fields):
                self._iis_event(dict(zip(fields, values)), path=path, raw_message=line)

        self._tail_file(path, record, header=header)

    def return_logs(self):
        with self.lock:
            return pd.DataFrame(self.events.copy())

    def stop_run(self):
        with self.lock:
            self.running = False
            self._stop_event.set()
            processes, threads = self.processes.copy(), self.monitor_threads.copy()
        for process in processes:
            self._stop_process(process)
        for thread in threads:
            if thread is threading.current_thread():
                continue
            thread.join(timeout=5)
            if thread.is_alive():
                logger.warning("Local monitor thread %s did not stop within the timeout", thread.name)
