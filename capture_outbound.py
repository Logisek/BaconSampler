import argparse
import csv
import ctypes
import datetime as dt
from email.utils import parsedate_to_datetime
import ipaddress
import json
import os
import socket
import subprocess
import sys
import time
import textwrap
from collections import defaultdict
from pathlib import Path

try:
    import psutil
except ImportError:  # pragma: no cover - runtime dependency
    psutil = None

try:
    import requests
except ImportError:  # pragma: no cover - runtime dependency
    requests = None

try:
    import dns.resolver
    import dns.reversename
except ImportError:  # pragma: no cover - runtime dependency
    dns = None

try:
    import geoip2.database
except ImportError:  # pragma: no cover - runtime dependency
    geoip2 = None

try:
    import IP2Location
except ImportError:  # pragma: no cover - runtime dependency
    IP2Location = None

try:
    from scapy.all import (
        IP,
        IPv6,
        TCP,
        UDP,
        DNS,
        DNSQR,
        conf,
        sniff,
        get_if_list,
        AsyncSniffer,
        wrpcap,
    )
except ImportError:  # pragma: no cover - runtime dependency
    IP = IPv6 = TCP = UDP = DNS = DNSQR = conf = sniff = get_if_list = AsyncSniffer = wrpcap = None

try:
    from scapy.arch.windows import get_windows_if_list
except ImportError:  # pragma: no cover - platform dependency
    get_windows_if_list = None

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def require_deps(
    require_geoip=False,
    require_ip2location=False,
    require_requests=False,
    require_pcap=False,
):
    missing = []
    if psutil is None:
        missing.append("psutil")
    if dns is None:
        missing.append("dnspython")
    if require_pcap and sniff is None:
        missing.append("scapy")
    if require_geoip and geoip2 is None:
        missing.append("geoip2")
    if require_ip2location and IP2Location is None:
        missing.append("IP2Location")
    if require_requests and requests is None:
        missing.append("requests")
    if missing:
        raise RuntimeError(
            "Missing dependencies: "
            + ", ".join(missing)
            + ". Install them from requirements.txt."
        )


def show_banner():
    
    print("")

    ascii_art = r"""
██████╗  █████╗  ██████╗ ██████╗ ███╗   ██╗
██╔══██╗██╔══██╗██╔════╝██╔═══██╗████╗  ██║
██████╔╝███████║██║     ██║   ██║██╔██╗ ██║
██╔══██╗██╔══██║██║     ██║   ██║██║╚██╗██║
██████╔╝██║  ██║╚██████╗╚██████╔╝██║ ╚████║
╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝
 ███████╗ █████╗ ███╗   ███╗██████╗ ██╗     ███████╗██████╗
 ██╔════╝██╔══██╗████╗ ████║██╔══██╗██║     ██╔════╝██╔══██╗
 ███████╗███████║██╔████╔██║██████╔╝██║     █████╗  ██████╔╝
 ╚════██║██╔══██║██║╚██╔╝██║██╔═══╝ ██║     ██╔══╝  ██╔══██╗
 ███████║██║  ██║██║ ╚═╝ ██║██║     ███████╗███████╗██║  ██║
 ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝     ╚══════╝╚══════╝╚═╝  ╚═╝
"""

    try:
        from colorama import Fore, Style

        print(f"{Fore.LIGHTMAGENTA_EX}{ascii_art}{Style.RESET_ALL}")
        print(
            f"{Fore.LIGHTYELLOW_EX}    Bacon Sampler - Sniffs outbound traffic for suspicious beacon-like callbacks{Style.RESET_ALL}"
        )
    except ImportError:
        print(ascii_art)
        print("    Bacon Sampler - Sniffs outbound traffic for suspicious beacon-like callbacks")

    print("    https://logisek.com | info@logisek.com")
    print("    GNU General Public License v3.0")
    print("")
    print("")


def log_event(level, message, log_json=False, **fields):
    if log_json:
        payload = {
            "timestamp": dt.datetime.utcnow().isoformat(timespec="seconds") + "Z",
            "level": level,
            "message": message,
        }
        if fields:
            payload.update(fields)
        print(json.dumps(payload), file=sys.stderr)
        return
    print(message, file=sys.stderr)


def get_local_ips():
    local_ips = set()
    for addrs in psutil.net_if_addrs().values():
        for addr in addrs:
            if addr.family == socket.AF_INET or addr.family == socket.AF_INET6:
                ip = addr.address.split("%")[0]
                local_ips.add(ip)
    return local_ips


def list_interfaces():
    if get_windows_if_list is not None:
        entries = []
        for idx, item in enumerate(get_windows_if_list()):
            entries.append(
                {
                    "index": idx,
                    "name": item.get("name"),
                    "description": item.get("description"),
                    "guid": item.get("guid"),
                    "device": item.get("npf_device") or item.get("name"),
                    "ipv4": ", ".join(item.get("ipv4") or []),
                    "ipv6": ", ".join(item.get("ipv6") or []),
                }
            )
        return entries

    return [
        {
            "index": idx,
            "name": name,
            "description": None,
            "guid": None,
            "device": name,
            "ipv4": None,
            "ipv6": None,
        }
        for idx, name in enumerate(get_if_list() or [])
    ]


def normalize_ip(ip):
    if ip is None:
        return None
    return ip.split("%")[0]


def resolve_ip(ip, cache, use_dns=True, timeout=2.0):
    ip = normalize_ip(ip)
    if ip in cache:
        return cache[ip]

    if not use_dns:
        cache[ip] = (None, None)
        return cache[ip]

    hostname = None
    fqdn = None
    if dns is not None:
        try:
            rev = dns.reversename.from_address(ip)
            answer = dns.resolver.resolve(rev, "PTR", lifetime=timeout)
            if answer:
                fqdn = str(answer[0]).rstrip(".")
                hostname = fqdn.split(".")[0] if fqdn else None
        except Exception:
            pass

    if not fqdn:
        try:
            previous_timeout = socket.getdefaulttimeout()
            socket.setdefaulttimeout(timeout)
            try:
                fqdn = socket.gethostbyaddr(ip)[0]
                hostname = fqdn.split(".")[0] if fqdn else None
            finally:
                socket.setdefaulttimeout(previous_timeout)
        except Exception:
            pass

    cache[ip] = (hostname, fqdn)
    return cache[ip]


def detect_geoip_db_type(path):
    if not path:
        return "geoip2"
    suffix = Path(path).suffix.lower()
    if suffix == ".mmdb":
        return "geoip2"
    if suffix == ".bin":
        return "ip2location"
    return "geoip2"


def resolve_geoip_db_type(path, requested):
    if requested == "auto":
        return detect_geoip_db_type(path)
    if requested in ("maxmind", "dbip"):
        return "geoip2"
    if requested == "ip2location":
        return "ip2location"
    return "geoip2"


def open_geoip_reader(path, db_type):
    if db_type == "geoip2":
        return geoip2.database.Reader(path), "geoip2"
    if db_type == "ip2location":
        reader = IP2Location.IP2Location()
        reader.open(path)
        return reader, "ip2location"
    raise ValueError(f"Unsupported GeoIP database type: {db_type}")


def resolve_country(ip, reader, cache, reader_type="geoip2"):
    ip = normalize_ip(ip)
    if ip in cache:
        return cache[ip]

    if not reader:
        cache[ip] = None
        return None

    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            cache[ip] = None
            return None
    except ValueError:
        cache[ip] = None
        return None

    try:
        if reader_type == "geoip2":
            response = reader.country(ip)
            country = response.country.name
        elif reader_type == "ip2location":
            record = reader.get_all(ip)
            country = getattr(record, "country_long", None) if record else None
            if country in ("-", "N/A"):
                country = None
        else:
            country = None
    except Exception:
        country = None

    cache[ip] = country
    return country


def parse_retry_after(value):
    if not value:
        return None
    try:
        delay = int(value)
        if delay < 0:
            return None
        return delay
    except (TypeError, ValueError):
        pass
    try:
        parsed = parsedate_to_datetime(value)
        if not parsed:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        now = dt.datetime.now(dt.timezone.utc)
        delay = (parsed - now).total_seconds()
        if delay < 0:
            return 0
        return int(delay)
    except Exception:
        return None


def load_geoip_cache(path):
    if not path:
        return {}
    path = Path(path)
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict):
            return data
    except Exception:
        return {}
    return {}


def save_geoip_cache(path, cache):
    if not path or cache is None:
        return
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", encoding="utf-8") as handle:
            json.dump(cache, handle, indent=2, sort_keys=True)
    except Exception:
        return


def resolve_country_online(ip, cache, service, timeout=3.0, retries=2, token=None):
    ip = normalize_ip(ip)
    if ip in cache:
        return cache[ip]

    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            cache[ip] = None
            return None
    except ValueError:
        cache[ip] = None
        return None

    country = None
    attempts = max(1, int(retries) + 1)
    headers = {"User-Agent": "beacons-outbound-capture/1.0"}
    for attempt in range(attempts):
        response = None
        try:
            if service == "ipapi":
                response = requests.get(
                    f"https://ipapi.co/{ip}/json/",
                    timeout=timeout,
                    headers=headers,
                )
            elif service == "ip-api":
                response = requests.get(
                    f"http://ip-api.com/json/{ip}?fields=status,country",
                    timeout=timeout,
                    headers=headers,
                )
            elif service == "ipinfo":
                url = f"https://ipinfo.io/{ip}/json"
                if token:
                    url = f"{url}?token={token}"
                response = requests.get(url, timeout=timeout, headers=headers)
        except Exception:
            response = None

        if response is None:
            if attempt < attempts - 1:
                continue
            break

        if response.status_code in (429, 503):
            retry_after = parse_retry_after(response.headers.get("Retry-After"))
            if retry_after is not None and attempt < attempts - 1:
                if retry_after > 0:
                    time.sleep(retry_after)
                continue

        if response.ok:
            try:
                data = response.json()
            except Exception:
                data = None
            if service == "ipapi":
                country = data.get("country_name") if data else None
            elif service == "ip-api":
                if data and data.get("status") == "success":
                    country = data.get("country")
                else:
                    country = None
            elif service == "ipinfo":
                country = data.get("country") if data else None
            break

        if attempt < attempts - 1 and response.status_code >= 500:
            continue
        break

    cache[ip] = country
    return country


def tokenize_list(values):
    tokens = []
    for value in values or []:
        for token in str(value).split(","):
            token = token.strip()
            if token:
                tokens.append(token)
    return tokens


def parse_port_ranges(values):
    ranges = []
    for token in tokenize_list(values):
        if "-" in token:
            start_str, end_str = token.split("-", 1)
        else:
            start_str, end_str = token, token
        try:
            start = int(start_str)
            end = int(end_str)
        except ValueError as exc:
            raise ValueError(f"Invalid port value: {token}") from exc
        if start < 1 or end < 1 or start > 65535 or end > 65535:
            raise ValueError(f"Port out of range: {token}")
        if end < start:
            raise ValueError(f"Port range reversed: {token}")
        ranges.append((start, end))
    return ranges


def parse_cidrs(values):
    networks = []
    for token in tokenize_list(values):
        try:
            networks.append(ipaddress.ip_network(token, strict=False))
        except ValueError as exc:
            raise ValueError(f"Invalid CIDR/IP: {token}") from exc
    return networks


def port_in_ranges(port, ranges):
    if port is None:
        return False
    for start, end in ranges:
        if start <= port <= end:
            return True
    return False


def ip_allowed(ip, allow_cidrs, deny_cidrs):
    try:
        addr = ipaddress.ip_address(ip) if ip else None
    except ValueError:
        addr = None
    if allow_cidrs:
        if addr is None:
            return False
        if not any(addr in network for network in allow_cidrs):
            return False
    if deny_cidrs and addr is not None:
        if any(addr in network for network in deny_cidrs):
            return False
    return True


def connection_matches_filters(proto, remote_port, remote_ip, filters):
    if not filters:
        return True
    if filters.get("protocols") and proto.upper() not in filters["protocols"]:
        return False
    if filters.get("port_ranges") and not port_in_ranges(
        remote_port, filters["port_ranges"]
    ):
        return False
    if not ip_allowed(
        remote_ip, filters.get("allow_cidrs"), filters.get("deny_cidrs")
    ):
        return False
    return True


def parse_protocols(values):
    protocols = set()
    for token in tokenize_list(values):
        upper = token.upper()
        if upper not in ("TCP", "UDP"):
            raise ValueError(f"Invalid protocol: {token}")
        protocols.add(upper)
    return protocols


def build_filters(args):
    protocols = parse_protocols(args.filter_protocol)
    port_ranges = parse_port_ranges(args.filter_port)
    allow_cidrs = parse_cidrs(args.allow_ip)
    deny_cidrs = parse_cidrs(args.deny_ip)
    if not protocols and not port_ranges and not allow_cidrs and not deny_cidrs:
        return {}
    return {
        "protocols": protocols,
        "port_ranges": port_ranges,
        "allow_cidrs": allow_cidrs,
        "deny_cidrs": deny_cidrs,
    }


def normalize_dns_name(name):
    if not name:
        return None
    if isinstance(name, bytes):
        try:
            name = name.decode("utf-8", errors="ignore")
        except Exception:
            name = str(name)
    return str(name).rstrip(".").lower()


def update_interval_stats(entry, now):
    interval = now - entry["last_seen"]
    if interval >= 0:
        entry["interval_sum"] += interval
        entry["interval_count"] += 1
        if entry["interval_min"] is None or interval < entry["interval_min"]:
            entry["interval_min"] = interval
        if entry["interval_max"] is None or interval > entry["interval_max"]:
            entry["interval_max"] = interval
    entry["last_seen"] = now


def update_byte_stats(entry, packet_size):
    if packet_size is None:
        return
    if entry.get("byte_count") is None:
        entry["byte_count"] = 0
    entry["byte_count"] += packet_size
    if entry.get("byte_min") is None or packet_size < entry["byte_min"]:
        entry["byte_min"] = packet_size
    if entry.get("byte_max") is None or packet_size > entry["byte_max"]:
        entry["byte_max"] = packet_size


def parse_packet(packet, local_ips, connections, filters, dns_stats=None, track_bytes=False):
    ip_layer = None
    if IP and IP in packet:
        ip_layer = packet[IP]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
    elif IPv6 and IPv6 in packet:
        ip_layer = packet[IPv6]
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
    else:
        return

    proto = None
    src_port = None
    dst_port = None
    if TCP and TCP in packet:
        proto = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif UDP and UDP in packet:
        proto = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    else:
        return

    src_ip = normalize_ip(src_ip)
    dst_ip = normalize_ip(dst_ip)
    if src_ip not in local_ips:
        return

    if not connection_matches_filters(proto, dst_port, dst_ip, filters):
        return

    key = (proto, src_ip, src_port, dst_ip, dst_port)
    packet_size = None
    if track_bytes:
        try:
            packet_size = len(packet)
        except Exception:
            packet_size = None
    now = time.time()
    if dns_stats is not None and DNS is not None and DNSQR is not None:
        try:
            if DNS in packet and packet[DNS].qr == 0 and DNSQR in packet:
                query_name = normalize_dns_name(packet[DNSQR].qname)
                if query_name:
                    key = (src_ip, dst_ip, dst_port, proto, query_name)
                    entry = dns_stats.get(key)
                    if not entry:
                        entry = {
                            "proto": proto,
                            "local_ip": src_ip,
                            "resolver_ip": dst_ip,
                            "resolver_port": dst_port,
                            "query_name": query_name,
                            "first_seen": now,
                            "last_seen": now,
                            "query_count": 0,
                            "byte_count": None,
                            "byte_min": None,
                            "byte_max": None,
                            "interval_sum": 0.0,
                            "interval_count": 0,
                            "interval_min": None,
                            "interval_max": None,
                        }
                        dns_stats[key] = entry
                    else:
                        update_interval_stats(entry, now)
                    entry["query_count"] += 1
                    if track_bytes:
                        update_byte_stats(entry, packet_size)
        except Exception:
            pass
    if key not in connections:
        connections[key] = {
            "proto": proto,
            "local_ip": src_ip,
            "local_port": src_port,
            "remote_ip": dst_ip,
            "remote_port": dst_port,
            "first_seen": now,
            "last_seen": now,
            "packet_count": 1,
            "byte_count": None,
            "byte_min": None,
            "byte_max": None,
            "interval_sum": 0.0,
            "interval_count": 0,
            "interval_min": None,
            "interval_max": None,
            "pid": None,
            "process_name": None,
            "source": "pcap",
        }
        if track_bytes and packet_size is not None:
            update_byte_stats(connections[key], packet_size)
    else:
        conn = connections[key]
        update_interval_stats(conn, now)
        conn["packet_count"] += 1
        if track_bytes and packet_size is not None:
            update_byte_stats(conn, packet_size)


def capture_pcap(
    duration,
    iface,
    packet_limit,
    pcap_out,
    show_progress,
    filters,
    dns_stats=None,
    track_bytes=False,
):
    connections = {}
    local_ips = get_local_ips()
    bpf = "tcp or udp"
    store_packets = bool(pcap_out)
    use_async = bool(show_progress and duration > 0)
    try:
        if use_async and AsyncSniffer is not None:
            sniffer = AsyncSniffer(
                iface=iface,
                filter=bpf,
                count=packet_limit if packet_limit > 0 else 0,
                store=store_packets,
                prn=lambda pkt: parse_packet(
                    pkt,
                    local_ips,
                    connections,
                    filters,
                    dns_stats=dns_stats,
                    track_bytes=track_bytes,
                ),
            )
            sniffer.start()
            start = time.time()
            while sniffer.running and (time.time() - start) < duration:
                remaining = max(0, int(duration - (time.time() - start)))
                if show_progress:
                    print(
                        f"Capturing... {remaining}s remaining",
                        file=sys.stderr,
                        flush=True,
                    )
                time.sleep(5 if remaining > 5 else 1)
            sniffer.stop()
            packets = sniffer.results
        else:
            packets = sniff(
                iface=iface,
                filter=bpf,
                timeout=duration,
                count=packet_limit if packet_limit > 0 else 0,
                store=store_packets,
                prn=lambda pkt: parse_packet(
                    pkt,
                    local_ips,
                    connections,
                    filters,
                    dns_stats=dns_stats,
                    track_bytes=track_bytes,
                ),
            )
    except Exception as exc:
        raise RuntimeError(format_capture_error(exc, iface)) from exc

    if pcap_out and wrpcap is not None:
        wrpcap(pcap_out, packets)
    return connections


def run_powershell_json(command):
    cmd = [
        "powershell",
        "-NoProfile",
        "-Command",
        command,
    ]
    result = subprocess.run(
        cmd, capture_output=True, text=True, check=False, encoding="utf-8"
    )
    if result.returncode != 0 or not result.stdout.strip():
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return None


def get_netstat_connections():
    entries = []
    tcp_cmd = (
        "Get-NetTCPConnection | "
        "Select-Object -Property LocalAddress,LocalPort,RemoteAddress,RemotePort,"
        "State,OwningProcess | ConvertTo-Json"
    )
    udp_cmd = (
        "Get-NetUDPEndpoint | "
        "Select-Object -Property LocalAddress,LocalPort,RemoteAddress,RemotePort,"
        "OwningProcess | ConvertTo-Json"
    )
    tcp_data = run_powershell_json(tcp_cmd)
    udp_data = run_powershell_json(udp_cmd)

    def normalize_rows(data, proto):
        if not data:
            return []
        if isinstance(data, dict):
            rows = [data]
        else:
            rows = data
        for row in rows:
            local_addr = normalize_ip(row.get("LocalAddress"))
            remote_addr = normalize_ip(row.get("RemoteAddress"))
            if not remote_addr or remote_addr in ("0.0.0.0", "::"):
                continue
            entries.append(
                {
                    "proto": proto,
                    "local_ip": local_addr,
                    "local_port": row.get("LocalPort"),
                    "remote_ip": remote_addr,
                    "remote_port": row.get("RemotePort"),
                    "pid": row.get("OwningProcess"),
                }
            )

    normalize_rows(tcp_data, "TCP")
    normalize_rows(udp_data, "UDP")
    return entries


def apply_correlation(connections, net_entries, include_unmatched):
    index = defaultdict(list)
    for item in net_entries:
        key = (
            item["proto"],
            item["local_ip"],
            item["local_port"],
            item["remote_ip"],
            item["remote_port"],
        )
        index[key].append(item)

    for key, conn in connections.items():
        if key in index:
            item = index[key][0]
            conn["pid"] = item.get("pid")
            conn["process_name"] = resolve_process_name(item.get("pid"))
            conn["source"] = "both"

    if include_unmatched:
        for key, items in index.items():
            if key in connections:
                continue
            item = items[0]
            connections[key] = {
                "proto": item["proto"],
                "local_ip": item["local_ip"],
                "local_port": item["local_port"],
                "remote_ip": item["remote_ip"],
                "remote_port": item["remote_port"],
                "first_seen": None,
                "last_seen": None,
                "packet_count": 0,
                "byte_count": None,
                "byte_min": None,
                "byte_max": None,
                "interval_sum": 0.0,
                "interval_count": 0,
                "interval_min": None,
                "interval_max": None,
                "pid": item.get("pid"),
                "process_name": resolve_process_name(item.get("pid")),
                "source": "netstat",
            }


def resolve_process_name(pid):
    if not pid:
        return None
    try:
        return psutil.Process(int(pid)).name()
    except Exception:
        return None


def build_output_rows(
    connections,
    geoip_reader,
    geoip_reader_type,
    geoip_online,
    filters,
    dns_timeout,
    use_dns,
    geoip_timeout=3.0,
    geoip_retries=2,
    geoip_cache=None,
    geoip_token=None,
    include_bytes=False,
):
    rows = []
    cache = {}
    country_cache = geoip_cache if geoip_cache is not None else {}
    for conn in connections.values():
        if not connection_matches_filters(
            conn["proto"], conn["remote_port"], conn["remote_ip"], filters
        ):
            continue
        remote_ip = conn["remote_ip"]
        hostname, fqdn = resolve_ip(
            remote_ip, cache, use_dns=use_dns, timeout=dns_timeout
        )
        if geoip_reader:
            country = resolve_country(
                remote_ip, geoip_reader, country_cache, reader_type=geoip_reader_type
            )
        elif geoip_online:
            country = resolve_country_online(
                remote_ip,
                country_cache,
                geoip_online,
                timeout=geoip_timeout,
                retries=geoip_retries,
                token=geoip_token,
            )
        else:
            country = None
        row = {
            "protocol": conn["proto"],
            "local_ip": conn["local_ip"],
            "local_port": conn["local_port"],
            "remote_ip": remote_ip,
            "remote_port": conn["remote_port"],
            "remote_hostname": hostname,
            "remote_fqdn": fqdn,
            "remote_country": country,
            "pid": conn["pid"],
            "process_name": conn["process_name"],
            "packet_count": conn["packet_count"],
        }
        if include_bytes:
            row["byte_count"] = conn.get("byte_count")
        row.update(
            {
                "duration_seconds": connection_duration(conn),
                "avg_interval_seconds": average_interval(conn),
                "interval_jitter_seconds": interval_jitter(conn),
                "first_seen": format_ts(conn["first_seen"]),
                "last_seen": format_ts(conn["last_seen"]),
                "source": conn["source"],
            }
        )
        rows.append(row)
    return rows


def format_ts(ts):
    if not ts:
        return None
    return dt.datetime.fromtimestamp(ts).isoformat(timespec="seconds")


def connection_duration(conn):
    first_seen = conn.get("first_seen")
    last_seen = conn.get("last_seen")
    if not first_seen or not last_seen:
        return None
    duration = last_seen - first_seen
    if duration < 0:
        return None
    return round(duration, 3)


def average_interval(conn):
    count = conn.get("interval_count") or 0
    if count <= 0:
        return None
    return round((conn.get("interval_sum") or 0.0) / count, 3)


def interval_jitter(conn):
    minimum = conn.get("interval_min")
    maximum = conn.get("interval_max")
    if minimum is None or maximum is None:
        return None
    return round(maximum - minimum, 3)


def byte_range(entry):
    minimum = entry.get("byte_min")
    maximum = entry.get("byte_max")
    if minimum is None or maximum is None:
        return None
    return maximum - minimum


def build_dns_rows(dns_stats, include_bytes=False):
    rows = []
    for entry in dns_stats.values():
        row = {
            "protocol": entry.get("proto"),
            "local_ip": entry.get("local_ip"),
            "remote_ip": entry.get("resolver_ip"),
            "remote_port": entry.get("resolver_port"),
            "dns_query": entry.get("query_name"),
            "query_count": entry.get("query_count"),
            "duration_seconds": connection_duration(entry),
            "avg_interval_seconds": average_interval(entry),
            "interval_jitter_seconds": interval_jitter(entry),
            "first_seen": format_ts(entry.get("first_seen")),
            "last_seen": format_ts(entry.get("last_seen")),
        }
        if include_bytes:
            row["byte_count"] = entry.get("byte_count")
            row["byte_min"] = entry.get("byte_min")
            row["byte_max"] = entry.get("byte_max")
            row["byte_range"] = byte_range(entry)
        rows.append(row)
    return rows


def build_connection_pattern_findings(rows, connections, settings, include_bytes=False):
    findings = []
    index = {}
    for conn in connections.values():
        key = (
            conn.get("proto"),
            conn.get("local_ip"),
            conn.get("local_port"),
            conn.get("remote_ip"),
            conn.get("remote_port"),
        )
        index[key] = conn

    for row in rows:
        key = (
            row.get("protocol"),
            row.get("local_ip"),
            row.get("local_port"),
            row.get("remote_ip"),
            row.get("remote_port"),
        )
        conn = index.get(key)
        duration = row.get("duration_seconds")
        avg_interval = row.get("avg_interval_seconds")
        jitter = row.get("interval_jitter_seconds")
        packet_count = row.get("packet_count") or 0

        if duration is not None and avg_interval is not None:
            if (
                duration >= settings["min_duration_seconds"]
                and packet_count >= settings["min_packets"]
                and settings["min_interval_seconds"]
                <= avg_interval
                <= settings["max_interval_seconds"]
                and (jitter is None or jitter <= settings["max_jitter_seconds"])
            ):
                reason = (
                    "steady intervals consistent with automated check-ins"
                    f" (avg={avg_interval}s, jitter={jitter}s, duration={duration}s)"
                )
                entry = dict(row)
                entry["pattern_type"] = "steady_intervals"
                entry["pattern_reason"] = reason
                if include_bytes:
                    entry["byte_min"] = conn.get("byte_min") if conn else None
                    entry["byte_max"] = conn.get("byte_max") if conn else None
                    entry["byte_range"] = byte_range(conn) if conn else None
                findings.append(entry)

        if (
            duration is not None
            and packet_count >= settings["min_packets"]
            and jitter is not None
            and jitter >= settings["high_jitter_seconds"]
        ):
            reason = (
                "high interval jitter suggests randomized timing"
                f" (avg={avg_interval}s, jitter={jitter}s, duration={duration}s)"
            )
            entry = dict(row)
            entry["pattern_type"] = "high_jitter"
            entry["pattern_reason"] = reason
            if include_bytes:
                entry["byte_min"] = conn.get("byte_min") if conn else None
                entry["byte_max"] = conn.get("byte_max") if conn else None
                entry["byte_range"] = byte_range(conn) if conn else None
            findings.append(entry)

        if include_bytes and conn and packet_count >= settings["min_packets"]:
            b_range = byte_range(conn)
            if b_range is not None and b_range <= settings["max_byte_jitter"]:
                reason = (
                    "consistent packet sizes observed"
                    f" (min={conn.get('byte_min')}B, max={conn.get('byte_max')}B)"
                )
                entry = dict(row)
                entry["pattern_type"] = "consistent_bytes"
                entry["pattern_reason"] = reason
                entry["byte_min"] = conn.get("byte_min")
                entry["byte_max"] = conn.get("byte_max")
                entry["byte_range"] = b_range
                findings.append(entry)

    for entry in build_unique_remote_ips(rows):
        if entry["connection_count"] >= settings["repeat_destination_min_connections"]:
            reason = (
                "repeated destination contacted across connections"
                f" (connections={entry['connection_count']}, "
                f"unique_processes={entry['unique_processes']})"
            )
            findings.append(
                {
                    "pattern_type": "repeated_destination",
                    "pattern_reason": reason,
                    "remote_ip": entry["remote_ip"],
                    "remote_country": entry["remote_country"],
                    "destination_connection_count": entry["connection_count"],
                    "destination_unique_processes": entry["unique_processes"],
                    "destination_unique_ports": entry["unique_remote_ports"],
                }
            )

    return findings


def build_dns_pattern_findings(rows, settings, include_bytes=False):
    findings = []
    for row in rows:
        duration = row.get("duration_seconds")
        avg_interval = row.get("avg_interval_seconds")
        jitter = row.get("interval_jitter_seconds")
        query_count = row.get("query_count") or 0

        if duration is not None and avg_interval is not None:
            if (
                duration >= settings["min_duration_seconds"]
                and query_count >= settings["dns_min_queries"]
                and settings["min_interval_seconds"]
                <= avg_interval
                <= settings["max_interval_seconds"]
                and (jitter is None or jitter <= settings["max_jitter_seconds"])
            ):
                reason = (
                    "steady DNS query cadence observed"
                    f" (avg={avg_interval}s, jitter={jitter}s, duration={duration}s)"
                )
                entry = dict(row)
                entry["pattern_type"] = "steady_intervals"
                entry["pattern_reason"] = reason
                findings.append(entry)

        if (
            duration is not None
            and query_count >= settings["dns_min_queries"]
            and jitter is not None
            and jitter >= settings["high_jitter_seconds"]
        ):
            reason = (
                "high DNS query jitter suggests randomized timing"
                f" (avg={avg_interval}s, jitter={jitter}s, duration={duration}s)"
            )
            entry = dict(row)
            entry["pattern_type"] = "high_jitter"
            entry["pattern_reason"] = reason
            findings.append(entry)

        if include_bytes and query_count >= settings["dns_min_queries"]:
            b_range = row.get("byte_range")
            if b_range is not None and b_range <= settings["max_byte_jitter"]:
                reason = (
                    "consistent DNS query sizes observed"
                    f" (min={row.get('byte_min')}B, max={row.get('byte_max')}B)"
                )
                entry = dict(row)
                entry["pattern_type"] = "consistent_bytes"
                entry["pattern_reason"] = reason
                findings.append(entry)

        if query_count >= settings["dns_min_queries"]:
            reason = (
                "repeated DNS queries for the same name"
                f" (queries={query_count})"
            )
            entry = dict(row)
            entry["pattern_type"] = "repeated_destination"
            entry["pattern_reason"] = reason
            findings.append(entry)

    return findings


def build_beacon_findings(rows, settings):
    findings = []
    for row in rows:
        duration = row.get("duration_seconds")
        avg_interval = row.get("avg_interval_seconds")
        jitter = row.get("interval_jitter_seconds")
        packet_count = row.get("packet_count") or 0
        if duration is None or avg_interval is None:
            continue
        if duration < settings["min_duration_seconds"]:
            continue
        if packet_count < settings["min_packets"]:
            continue
        if not (settings["min_interval_seconds"] <= avg_interval <= settings["max_interval_seconds"]):
            continue
        if jitter is not None and jitter > settings["max_jitter_seconds"]:
            continue
        rate = packet_count / duration if duration > 0 else None
        if rate is not None and rate > settings["max_packet_rate"]:
            continue
        reason = (
            "low-and-slow intervals with steady cadence"
            f" (avg={avg_interval}s, jitter={jitter}s, duration={duration}s,"
            f" packets={packet_count}, rate={round(rate, 4) if rate is not None else 'n/a'}/s)"
        )
        entry = dict(row)
        entry["beacon_reason"] = reason
        findings.append(entry)
    return findings


def beacon_fieldnames(include_bytes=False):
    fields = [
        "protocol",
        "local_ip",
        "local_port",
        "remote_ip",
        "remote_port",
        "remote_hostname",
        "remote_fqdn",
        "remote_country",
        "pid",
        "process_name",
        "packet_count",
        "duration_seconds",
        "avg_interval_seconds",
        "interval_jitter_seconds",
        "first_seen",
        "last_seen",
        "source",
        "beacon_reason",
    ]
    if include_bytes:
        fields.insert(fields.index("duration_seconds"), "byte_count")
    return fields


def output_fieldnames(include_bytes=False):
    fields = [
        "protocol",
        "local_ip",
        "local_port",
        "remote_ip",
        "remote_port",
        "remote_hostname",
        "remote_fqdn",
        "remote_country",
        "pid",
        "process_name",
        "packet_count",
        "duration_seconds",
        "avg_interval_seconds",
        "interval_jitter_seconds",
        "first_seen",
        "last_seen",
        "source",
    ]
    if include_bytes:
        fields.insert(fields.index("duration_seconds"), "byte_count")
    return fields


def connection_pattern_fieldnames(include_bytes=False):
    fields = [
        "pattern_type",
        "pattern_reason",
        "protocol",
        "local_ip",
        "local_port",
        "remote_ip",
        "remote_port",
        "remote_hostname",
        "remote_fqdn",
        "remote_country",
        "pid",
        "process_name",
        "packet_count",
    ]
    if include_bytes:
        fields.extend(["byte_count", "byte_min", "byte_max", "byte_range"])
    fields.extend(
        [
            "duration_seconds",
            "avg_interval_seconds",
            "interval_jitter_seconds",
            "first_seen",
            "last_seen",
            "source",
            "destination_connection_count",
            "destination_unique_processes",
            "destination_unique_ports",
        ]
    )
    return fields


def dns_pattern_fieldnames(include_bytes=False):
    fields = [
        "pattern_type",
        "pattern_reason",
        "protocol",
        "local_ip",
        "remote_ip",
        "remote_port",
        "dns_query",
        "query_count",
        "duration_seconds",
        "avg_interval_seconds",
        "interval_jitter_seconds",
        "first_seen",
        "last_seen",
    ]
    if include_bytes:
        fields.extend(["byte_count", "byte_min", "byte_max", "byte_range"])
    return fields


def unique_connections_fieldnames():
    return [
        "protocol",
        "remote_ip",
        "remote_port",
        "remote_hostname",
        "remote_fqdn",
        "remote_country",
    ]


def unique_processes_fieldnames():
    return [
        "pid",
        "process_name",
        "connection_count",
        "unique_remote_ips",
    ]


def group_fieldnames(group_key):
    if group_key == "remote_ip":
        return [
            "remote_ip",
            "remote_country",
            "connection_count",
            "unique_processes",
            "unique_remote_ports",
        ]
    if group_key == "process":
        return [
            "pid",
            "process_name",
            "connection_count",
            "unique_remote_ips",
        ]
    if group_key == "country":
        return [
            "remote_country",
            "connection_count",
            "unique_remote_ips",
            "unique_processes",
        ]
    return None


def write_csv(rows, path, headers=None):
    if not rows and not headers:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        fieldnames = headers or list(rows[0].keys())
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        if rows:
            writer.writerows(rows)


def write_json(rows, path):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)


def write_html_tables(tables, path):
    if not tables:
        return
    with open(path, "w", encoding="utf-8") as f:
        f.write("<!doctype html>\n<html>\n<head>\n")
        f.write("<meta charset=\"utf-8\"/>\n")
        f.write("<title>Outbound Connections</title>\n")
        f.write(
            "<style>"
            "body{font-family:Arial, sans-serif;}"
            "table{border-collapse:collapse;width:100%;}"
            "th,td{border:1px solid #ccc;padding:6px;text-align:left;}"
            "th{background:#f2f2f2;}"
            "tr:nth-child(even){background:#fafafa;}"
            "</style>\n"
        )
        f.write("</head>\n<body>\n")
        f.write("<h1>Outbound Connections</h1>\n")
        for title, rows in tables:
            f.write(f"<h2>{title}</h2>\n")
            if not rows:
                f.write("<p>No data.</p>\n")
                continue
            headers = list(rows[0].keys())
            f.write("<table>\n<thead><tr>")
            for h in headers:
                f.write(f"<th>{h}</th>")
            f.write("</tr></thead>\n<tbody>\n")
            for row in rows:
                f.write("<tr>")
                for h in headers:
                    value = "" if row.get(h) is None else str(row.get(h))
                    value = (
                        value.replace("&", "&amp;")
                        .replace("<", "&lt;")
                        .replace(">", "&gt;")
                    )
                    f.write(f"<td>{value}</td>")
                f.write("</tr>\n")
            f.write("</tbody>\n</table>\n")
        f.write("</body>\n</html>\n")


def print_console(rows):
    try:
        from tabulate import tabulate
    except ImportError:
        print("Missing dependency: tabulate. Install from requirements.txt.")
        return
    wrapped_rows = []
    for row in rows:
        wrapped = dict(row)
        wrapped["protocol"] = wrap_text(wrapped.get("protocol"), 6)
        wrapped["local_ip"] = wrap_text(wrapped.get("local_ip"), 18)
        wrapped["local_port"] = wrap_text(wrapped.get("local_port"), 6)
        wrapped["remote_ip"] = wrap_text(wrapped.get("remote_ip"), 18)
        wrapped["remote_port"] = wrap_text(wrapped.get("remote_port"), 6)
        wrapped["remote_hostname"] = wrap_text(wrapped.get("remote_hostname"), 22)
        wrapped["remote_fqdn"] = wrap_text(wrapped.get("remote_fqdn"), 26)
        wrapped["remote_country"] = wrap_text(wrapped.get("remote_country"), 16)
        wrapped["pid"] = wrap_text(wrapped.get("pid"), 6)
        wrapped["process_name"] = wrap_text(wrapped.get("process_name"), 18)
        wrapped["packet_count"] = wrap_text(wrapped.get("packet_count"), 8)
    if "byte_count" in wrapped:
        wrapped["byte_count"] = wrap_text(wrapped.get("byte_count"), 10)
        wrapped["first_seen"] = wrap_text(wrapped.get("first_seen"), 19)
        wrapped["last_seen"] = wrap_text(wrapped.get("last_seen"), 19)
        wrapped["source"] = wrap_text(wrapped.get("source"), 8)
        for key in list(wrapped.keys()):
            wrapped[key] = truncate_lines(wrapped[key], 3)
        wrapped_rows.append(wrapped)
    print(
        tabulate(
            wrapped_rows,
            headers="keys",
            tablefmt="grid",
            showindex=False,
        )
    )


def wrap_text(value, width):
    if value is None:
        return None
    text = str(value)
    if width <= 0 or len(text) <= width:
        return text
    return "\n".join(textwrap.wrap(text, width=width, break_long_words=False))


def truncate_lines(value, max_lines):
    if value is None:
        return None
    text = str(value)
    lines = text.splitlines()
    if max_lines <= 0 or len(lines) <= max_lines:
        return text
    keep = lines[:max_lines]
    if keep:
        keep[-1] = keep[-1] + "..."
    return "\n".join(keep)


def build_unique_connections(rows):
    index = {}
    for row in rows:
        key = (
            row.get("protocol"),
            row.get("remote_ip"),
            row.get("remote_port"),
            row.get("remote_hostname"),
            row.get("remote_fqdn"),
            row.get("remote_country"),
        )
        if key not in index:
            index[key] = {
                "protocol": row.get("protocol"),
                "remote_ip": row.get("remote_ip"),
                "remote_port": row.get("remote_port"),
                "remote_hostname": row.get("remote_hostname"),
                "remote_fqdn": row.get("remote_fqdn"),
                "remote_country": row.get("remote_country"),
            }
    return list(index.values())


def build_unique_processes(rows):
    index = {}
    for row in rows:
        pid = row.get("pid")
        pname = row.get("process_name") or "Unknown"
        key = (pid, pname)
        entry = index.get(key)
        if not entry:
            entry = {
                "pid": pid,
                "process_name": pname,
                "connection_count": 0,
                "unique_remote_ips": set(),
            }
            index[key] = entry
        entry["connection_count"] += 1
        if row.get("remote_ip"):
            entry["unique_remote_ips"].add(row.get("remote_ip"))

    results = []
    for entry in index.values():
        results.append(
            {
                "pid": entry["pid"],
                "process_name": entry["process_name"],
                "connection_count": entry["connection_count"],
                "unique_remote_ips": len(entry["unique_remote_ips"]),
            }
        )
    return results


def build_unique_remote_ips(rows):
    index = {}
    for row in rows:
        remote_ip = row.get("remote_ip") or "Unknown"
        entry = index.get(remote_ip)
        if not entry:
            entry = {
                "remote_ip": remote_ip,
                "remote_country": None,
                "connection_count": 0,
                "unique_processes": set(),
                "unique_remote_ports": set(),
            }
            index[remote_ip] = entry
        entry["connection_count"] += 1
        if row.get("remote_port") is not None:
            entry["unique_remote_ports"].add(row.get("remote_port"))
        pname = row.get("process_name") or (
            f'pid:{row.get("pid")}' if row.get("pid") else None
        )
        if pname:
            entry["unique_processes"].add(pname)
        country = row.get("remote_country")
        if country:
            if entry["remote_country"] is None:
                entry["remote_country"] = country
            elif entry["remote_country"] != country:
                entry["remote_country"] = "Multiple"

    results = []
    for entry in index.values():
        results.append(
            {
                "remote_ip": entry["remote_ip"],
                "remote_country": entry["remote_country"],
                "connection_count": entry["connection_count"],
                "unique_processes": len(entry["unique_processes"]),
                "unique_remote_ports": len(entry["unique_remote_ports"]),
            }
        )
    return results


def build_unique_countries(rows):
    index = {}
    for row in rows:
        country = row.get("remote_country") or "Unknown"
        entry = index.get(country)
        if not entry:
            entry = {
                "remote_country": country,
                "connection_count": 0,
                "unique_remote_ips": set(),
                "unique_processes": set(),
            }
            index[country] = entry
        entry["connection_count"] += 1
        if row.get("remote_ip"):
            entry["unique_remote_ips"].add(row.get("remote_ip"))
        pname = row.get("process_name") or (
            f'pid:{row.get("pid")}' if row.get("pid") else None
        )
        if pname:
            entry["unique_processes"].add(pname)

    results = []
    for entry in index.values():
        results.append(
            {
                "remote_country": entry["remote_country"],
                "connection_count": entry["connection_count"],
                "unique_remote_ips": len(entry["unique_remote_ips"]),
                "unique_processes": len(entry["unique_processes"]),
            }
        )
    return results


def parse_group_by(values):
    tokens = tokenize_list(values)
    if not tokens:
        return []
    allowed = {"remote_ip", "process", "country"}
    unknown = [token for token in tokens if token not in allowed]
    if unknown:
        raise ValueError(f"Invalid group-by value(s): {', '.join(unknown)}")
    seen = set()
    ordered = []
    for token in tokens:
        if token not in seen:
            ordered.append(token)
            seen.add(token)
    return ordered


def apply_top_limit(rows, top, secondary_key):
    ordered = list(rows)
    ordered.sort(
        key=lambda item: (
            -(item.get("connection_count") or 0),
            str(item.get(secondary_key) or ""),
        )
    )
    if top and top > 0:
        return ordered[:top]
    return ordered


def build_group_summaries(rows, group_by, top):
    tables = []
    labels = {
        "remote_ip": "Remote IP",
        "process": "Process",
        "country": "Country",
    }
    builders = {
        "remote_ip": (build_unique_remote_ips, "remote_ip"),
        "process": (build_unique_processes, "process_name"),
        "country": (build_unique_countries, "remote_country"),
    }
    for key in group_by:
        builder, secondary_key = builders[key]
        summary = builder(rows)
        summary = apply_top_limit(summary, top, secondary_key)
        label = labels[key]
        title = f"Summary by {label}" if not top else f"Top {top} by {label}"
        suffix = f"group_{key}" if not top else f"group_{key}_top{top}"
        tables.append((title, summary, suffix, key))
    return tables


def build_beacon_settings(args):
    return {
        "min_duration_seconds": args.beacon_min_duration,
        "min_packets": args.beacon_min_packets,
        "min_interval_seconds": args.beacon_min_interval,
        "max_interval_seconds": args.beacon_max_interval,
        "max_jitter_seconds": args.beacon_max_jitter,
        "max_packet_rate": args.beacon_max_rate,
    }


def build_pattern_settings(args):
    return {
        "min_duration_seconds": args.beacon_min_duration,
        "min_packets": args.beacon_min_packets,
        "min_interval_seconds": args.beacon_min_interval,
        "max_interval_seconds": args.beacon_max_interval,
        "max_jitter_seconds": args.beacon_max_jitter,
        "high_jitter_seconds": args.pattern_high_jitter,
        "repeat_destination_min_connections": args.pattern_repeat_destination,
        "max_byte_jitter": args.pattern_max_byte_jitter,
        "dns_min_queries": args.dns_pattern_min_queries,
    }


def derive_suffixed_path(path, suffix):
    if not path:
        return None
    p = Path(path)
    if p.suffix:
        return str(p.with_name(f"{p.stem}_{suffix}{p.suffix}"))
    return f"{path}_{suffix}"


def ensure_output_dir(output_dir):
    if not output_dir:
        return None
    path = Path(output_dir)
    path.mkdir(parents=True, exist_ok=True)
    return path


def resolve_output_path(path, output_dir):
    if not path:
        return None
    if not output_dir:
        return path
    return str(Path(output_dir) / Path(path).name)


def parse_interfaces(interface_args, interfaces_arg):
    tokens = []
    if interface_args:
        tokens.extend(interface_args)
    if interfaces_arg:
        tokens.extend([item.strip() for item in interfaces_arg.split(",") if item.strip()])

    if not tokens:
        return None

    catalog = list_interfaces()
    by_index = {str(item["index"]): item for item in catalog}
    by_name = {}
    for item in catalog:
        for key in (item.get("name"), item.get("description"), item.get("device")):
            if key:
                by_name[key.lower()] = item

    resolved = []
    for token in tokens:
        token_str = str(token).strip()
        if token_str in by_index:
            resolved.append(by_index[token_str]["device"])
            continue
        lookup = by_name.get(token_str.lower())
        if lookup:
            resolved.append(lookup["device"])
            continue
        resolved.append(token_str)
    return resolved


def format_interface_not_found(missing, catalog):
    requested = ", ".join(missing)
    lines = [
        f"Interface not found: {requested}.",
        "Use --list-interfaces to see available interfaces.",
    ]
    if catalog:
        lines.append("Available interfaces:")
        for entry in catalog:
            name = entry.get("name") or entry.get("device") or "unknown"
            desc = entry.get("description") or ""
            device = entry.get("device") or ""
            detail = name
            if desc:
                detail = f"{detail} - {desc}"
            if device and device != name:
                detail = f"{detail} ({device})"
            lines.append(f"  - {detail}")
    return "\n".join(lines)


def validate_interfaces(iface):
    if not iface:
        return
    catalog = list_interfaces()
    devices = {item.get("device") for item in catalog if item.get("device")}
    missing = [name for name in iface if name not in devices]
    if missing:
        raise ValueError(format_interface_not_found(missing, catalog))


def format_capture_error(exc, iface):
    message = str(exc)
    if "Interface" in message and "not found" in message:
        requested = iface or []
        catalog = list_interfaces()
        return format_interface_not_found(requested or ["(default)"], catalog)
    return f"Packet capture failed: {message}"


def main():
    parser = argparse.ArgumentParser(
        description="List outbound connections using libpcap (Npcap) on Windows."
    )
    parser.add_argument(
        "--mode",
        choices=["pcap", "pcap_plus_netstat", "both"],
        default="pcap",
        help="pcap: capture only; pcap_plus_netstat: add PID correlation; "
        "both: also add netstat-only connections",
    )
    parser.add_argument("--duration", type=int, default=15, help="Capture seconds")
    parser.add_argument("--packet-limit", type=int, default=0, help="0 = unlimited")
    parser.add_argument(
        "--interface",
        action="append",
        help="Interface name for capture (repeatable)",
    )
    parser.add_argument(
        "--interfaces",
        help="Comma-separated interface names for capture",
    )
    parser.add_argument(
        "--filter-protocol",
        action="append",
        help="Protocol(s) to include: tcp,udp (repeat or comma-separated)",
    )
    parser.add_argument(
        "--filter-port",
        action="append",
        help="Remote port(s) or range(s) to include, e.g. 80,443,1000-2000",
    )
    parser.add_argument(
        "--allow-ip",
        action="append",
        help="Allow remote IP CIDR(s) (repeat or comma-separated)",
    )
    parser.add_argument(
        "--deny-ip",
        action="append",
        help="Deny remote IP CIDR(s) (repeat or comma-separated)",
    )
    parser.add_argument(
        "--group-by",
        action="append",
        help="Group summary output by: remote_ip, process, country (repeat or comma-separated)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=0,
        help="Limit group summary rows to top N (0 = all)",
    )
    parser.add_argument(
        "--beacon-min-duration",
        type=int,
        default=120,
        help="Minimum connection duration seconds for beacon detection",
    )
    parser.add_argument(
        "--beacon-min-packets",
        type=int,
        default=4,
        help="Minimum packet count for beacon detection",
    )
    parser.add_argument(
        "--beacon-min-interval",
        type=int,
        default=30,
        help="Minimum average interval seconds for beacon detection",
    )
    parser.add_argument(
        "--beacon-max-interval",
        type=int,
        default=3600,
        help="Maximum average interval seconds for beacon detection",
    )
    parser.add_argument(
        "--beacon-max-jitter",
        type=int,
        default=15,
        help="Maximum interval jitter seconds for beacon detection",
    )
    parser.add_argument(
        "--beacon-max-rate",
        type=float,
        default=0.1,
        help="Maximum packets per second for beacon detection",
    )
    parser.add_argument(
        "--pattern-high-jitter",
        type=float,
        default=120,
        help="Interval jitter seconds to flag randomized timing patterns",
    )
    parser.add_argument(
        "--pattern-repeat-destination",
        type=int,
        default=4,
        help="Minimum connection count to flag repeated destinations",
    )
    parser.add_argument(
        "--pattern-max-byte-jitter",
        type=int,
        default=64,
        help="Maximum byte size range to flag consistent sizes",
    )
    parser.add_argument(
        "--dns-pattern-min-queries",
        type=int,
        default=4,
        help="Minimum DNS query count to flag repeated patterns",
    )
    parser.add_argument(
        "--list-interfaces", action="store_true", help="List capture interfaces"
    )
    parser.add_argument("--csv", default="outbound_connections.csv")
    parser.add_argument("--json", default="outbound_connections.json")
    parser.add_argument("--html", help="Write output to an HTML file")
    parser.add_argument(
        "--no-console", action="store_true", help="Disable console table output"
    )
    parser.add_argument(
        "--pcap-out",
        help="Write captured packets to a pcap file",
    )
    parser.add_argument(
        "--output-dir",
        help="Write output files into this directory",
    )
    parser.add_argument(
        "--track-bytes",
        action="store_true",
        help="Track total bytes per connection when available",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable progress output during capture",
    )
    parser.add_argument(
        "--log-json",
        action="store_true",
        help="Emit warnings/errors as JSON lines to stderr",
    )
    parser.add_argument(
        "--geoip-db",
        help="Path to GeoIP database (GeoLite2/DB-IP .mmdb or IP2Location .BIN)",
    )
    parser.add_argument(
        "--geoip-db-type",
        choices=["auto", "maxmind", "dbip", "ip2location"],
        default="auto",
        help="GeoIP database type (default: auto by file extension)",
    )
    parser.add_argument(
        "--geoip-online",
        choices=["ipapi", "ip-api", "ipinfo"],
        help="Use a free online GeoIP service (rate-limited)",
    )
    parser.add_argument(
        "--geoip-online-token",
        help="API token for online GeoIP provider (e.g. IPinfo token)",
    )
    parser.add_argument(
        "--geoip-cache-path",
        help="Override path for online GeoIP cache JSON",
    )
    parser.add_argument(
        "--geoip-timeout",
        type=float,
        default=3.0,
        help="Online GeoIP request timeout in seconds (default: 3.0)",
    )
    parser.add_argument(
        "--geoip-retries",
        type=int,
        default=2,
        help="Online GeoIP retry attempts (default: 2)",
    )
    parser.add_argument(
        "--dns-timeout",
        type=float,
        default=2.0,
        help="DNS lookup timeout in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Disable DNS reverse lookup for remote hosts",
    )
    args = parser.parse_args()

    if args.geoip_db:
        geoip_path = Path(args.geoip_db)
        if not geoip_path.exists():
            parser.error(f"GeoIP database not found: {geoip_path}")
        if not geoip_path.is_file():
            parser.error(f"GeoIP database path is not a file: {geoip_path}")

    geoip_db_type = None
    if args.geoip_db:
        geoip_db_type = resolve_geoip_db_type(args.geoip_db, args.geoip_db_type)

    require_deps(
        require_geoip=bool(args.geoip_db and geoip_db_type == "geoip2"),
        require_ip2location=bool(args.geoip_db and geoip_db_type == "ip2location"),
        require_requests=bool(args.geoip_online),
        require_pcap=False,
    )

    if args.list_interfaces:
        entries = list_interfaces()
        rows = [
            {
                "index": e["index"],
                "name": e["name"],
                "description": e["description"],
                "device": e["device"],
                "ipv4": e["ipv4"],
                "ipv6": e["ipv6"],
            }
            for e in entries
        ]
        for row in rows:
            row["name"] = wrap_text(row["name"], 22)
            row["description"] = wrap_text(row["description"], 36)
            row["device"] = wrap_text(row["device"], 36)
            row["ipv4"] = wrap_text(row["ipv4"], 24)
            row["ipv6"] = wrap_text(row["ipv6"], 24)
        try:
            from tabulate import tabulate

            print(tabulate(rows, headers="keys", tablefmt="grid", showindex=False))
        except ImportError:
            for row in rows:
                print(
                    f'{row["index"]}: {row["name"]} | {row["description"]} | '
                    f'{row["device"]} | {row["ipv4"]} | {row["ipv6"]}'
                )
        return

    iface = parse_interfaces(args.interface, args.interfaces)
    try:
        validate_interfaces(iface)
    except ValueError as exc:
        parser.error(str(exc))

    try:
        filters = build_filters(args)
    except ValueError as exc:
        parser.error(str(exc))
    try:
        group_by = parse_group_by(args.group_by)
    except ValueError as exc:
        parser.error(str(exc))
    if args.top < 0:
        parser.error("--top must be 0 or greater")
    if args.beacon_min_duration < 0:
        parser.error("--beacon-min-duration must be 0 or greater")
    if args.beacon_min_packets < 1:
        parser.error("--beacon-min-packets must be 1 or greater")
    if args.beacon_min_interval < 0:
        parser.error("--beacon-min-interval must be 0 or greater")
    if args.beacon_max_interval < 0:
        parser.error("--beacon-max-interval must be 0 or greater")
    if args.beacon_max_interval < args.beacon_min_interval:
        parser.error("--beacon-max-interval must be >= --beacon-min-interval")
    if args.beacon_max_jitter < 0:
        parser.error("--beacon-max-jitter must be 0 or greater")
    if args.beacon_max_rate <= 0:
        parser.error("--beacon-max-rate must be greater than 0")
    if args.pattern_high_jitter < 0:
        parser.error("--pattern-high-jitter must be 0 or greater")
    if args.pattern_repeat_destination < 1:
        parser.error("--pattern-repeat-destination must be 1 or greater")
    if args.pattern_max_byte_jitter < 0:
        parser.error("--pattern-max-byte-jitter must be 0 or greater")
    if args.dns_pattern_min_queries < 1:
        parser.error("--dns-pattern-min-queries must be 1 or greater")
    if args.dns_timeout <= 0:
        parser.error("--dns-timeout must be greater than 0")
    if args.geoip_timeout <= 0:
        parser.error("--geoip-timeout must be greater than 0")
    if args.geoip_retries < 0:
        parser.error("--geoip-retries must be 0 or greater")

    try:
        output_dir = ensure_output_dir(args.output_dir)
    except OSError as exc:
        parser.error(f"Unable to create output directory: {exc}")

    csv_path = resolve_output_path(args.csv, output_dir)
    json_path = resolve_output_path(args.json, output_dir)
    html_path = resolve_output_path(args.html, output_dir)
    pcap_path = resolve_output_path(args.pcap_out, output_dir)
    geoip_cache_path = None
    geoip_cache = None
    service_cache = None
    if args.geoip_online:
        if args.geoip_cache_path:
            cache_path = Path(args.geoip_cache_path)
            if not cache_path.is_absolute() and output_dir:
                cache_path = Path(output_dir) / cache_path
            geoip_cache_path = cache_path
        else:
            geoip_cache_path = Path(output_dir or ".") / "geoip_online_cache.json"
        geoip_cache = load_geoip_cache(geoip_cache_path)
        service_cache = geoip_cache.setdefault(args.geoip_online, {})

    if not is_admin():
        log_event(
            "warning",
            "Warning: run as Administrator for full visibility.",
            log_json=args.log_json,
            hint="Run from an elevated Administrator session for full visibility.",
        )

    if conf is not None:
        conf.use_pcap = True

    geoip_reader = None
    geoip_reader_type = None
    if args.geoip_db:
        geoip_reader, geoip_reader_type = open_geoip_reader(
            args.geoip_db, geoip_db_type
        )

    connections = {}
    dns_stats = {}
    fallback_to_netstat = False
    exit_code = 0
    if args.mode in ("pcap", "pcap_plus_netstat", "both"):
        if sniff is None or conf is None:
            log_event(
                "warning",
                "Warning: packet capture unavailable (Npcap/scapy missing). "
                "Falling back to netstat-only results.",
                log_json=args.log_json,
                mode=args.mode,
            )
            fallback_to_netstat = True
            exit_code = 2
        else:
            try:
                connections = capture_pcap(
                    args.duration,
                    iface,
                    args.packet_limit,
                    pcap_path,
                    show_progress=not args.no_progress,
                    filters=filters,
                    dns_stats=dns_stats,
                    track_bytes=args.track_bytes,
                )
            except RuntimeError as exc:
                log_event(
                    "error",
                    "Packet capture failed.",
                    log_json=args.log_json,
                    error=str(exc),
                    mode=args.mode,
                )
                log_event(
                    "warning",
                    "Warning: falling back to netstat-only results.",
                    log_json=args.log_json,
                    mode=args.mode,
                )
                fallback_to_netstat = True
                exit_code = 2

    if not args.no_progress:
        print("Capture complete. Resolving metadata...", file=sys.stderr, flush=True)

    if fallback_to_netstat:
        net_entries = get_netstat_connections()
        apply_correlation(connections, net_entries, include_unmatched=True)
    elif args.mode in ("pcap_plus_netstat", "both"):
        net_entries = get_netstat_connections()
        apply_correlation(connections, net_entries, include_unmatched=args.mode == "both")

    rows = build_output_rows(
        connections,
        geoip_reader,
        geoip_reader_type,
        args.geoip_online,
        filters,
        dns_timeout=args.dns_timeout,
        use_dns=not args.no_dns,
        geoip_timeout=args.geoip_timeout,
        geoip_retries=args.geoip_retries,
        geoip_cache=service_cache,
        geoip_token=(
            args.geoip_online_token or os.getenv("IPINFO_TOKEN")
            if args.geoip_online == "ipinfo"
            else None
        ),
        include_bytes=args.track_bytes,
    )
    unique_connections = build_unique_connections(rows)
    unique_processes = build_unique_processes(rows)
    group_tables = build_group_summaries(rows, group_by, args.top)
    beacon_settings = build_beacon_settings(args)
    beacon_findings = build_beacon_findings(rows, beacon_settings)
    pattern_settings = build_pattern_settings(args)
    connection_patterns = build_connection_pattern_findings(
        rows,
        connections,
        pattern_settings,
        include_bytes=args.track_bytes,
    )
    dns_rows = build_dns_rows(dns_stats, include_bytes=args.track_bytes)
    dns_patterns = build_dns_pattern_findings(
        dns_rows,
        pattern_settings,
        include_bytes=args.track_bytes,
    )

    if not args.no_progress:
        print("Writing outputs...", file=sys.stderr, flush=True)

    if not args.no_console:
        print("All outbound connections:", file=sys.stderr)
        print_console(rows)
        print("\nUnique outbound endpoints:", file=sys.stderr)
        print_console(unique_connections)
        print("\nProcesses with outbound connections:", file=sys.stderr)
        print_console(unique_processes)
        for title, data, _suffix, _key in group_tables:
            print(f"\n{title}:", file=sys.stderr)
            print_console(data)
        print("\nSuspicious beacon-like activity:", file=sys.stderr)
        if beacon_findings:
            print_console(beacon_findings)
        else:
            print("No data.", file=sys.stderr)
        print("\nSuspicious connection patterns:", file=sys.stderr)
        if connection_patterns:
            print_console(connection_patterns)
        else:
            print("No data.", file=sys.stderr)
        print("\nSuspicious DNS query patterns:", file=sys.stderr)
        if dns_patterns:
            print_console(dns_patterns)
        else:
            print("No data.", file=sys.stderr)
    if csv_path:
        write_csv(rows, csv_path, headers=output_fieldnames(include_bytes=args.track_bytes))
        write_csv(
            unique_connections,
            derive_suffixed_path(csv_path, "unique_connections"),
            headers=unique_connections_fieldnames(),
        )
        write_csv(
            unique_processes,
            derive_suffixed_path(csv_path, "unique_processes"),
            headers=unique_processes_fieldnames(),
        )
        for _title, data, suffix, key in group_tables:
            write_csv(
                data,
                derive_suffixed_path(csv_path, suffix),
                headers=group_fieldnames(key),
            )
        write_csv(
            beacon_findings,
            derive_suffixed_path(csv_path, "beacon_findings"),
            headers=beacon_fieldnames(include_bytes=args.track_bytes),
        )
        write_csv(
            connection_patterns,
            derive_suffixed_path(csv_path, "connection_patterns"),
            headers=connection_pattern_fieldnames(include_bytes=args.track_bytes),
        )
        write_csv(
            dns_patterns,
            derive_suffixed_path(csv_path, "dns_patterns"),
            headers=dns_pattern_fieldnames(include_bytes=args.track_bytes),
        )
    if json_path:
        write_json(rows, json_path)
        write_json(
            unique_connections,
            derive_suffixed_path(json_path, "unique_connections"),
        )
        write_json(
            unique_processes,
            derive_suffixed_path(json_path, "unique_processes"),
        )
        for _title, data, suffix, _key in group_tables:
            write_json(data, derive_suffixed_path(json_path, suffix))
        write_json(beacon_findings, derive_suffixed_path(json_path, "beacon_findings"))
        write_json(
            connection_patterns,
            derive_suffixed_path(json_path, "connection_patterns"),
        )
        write_json(dns_patterns, derive_suffixed_path(json_path, "dns_patterns"))
    if html_path:
        write_html_tables(
            [
                ("All outbound connections", rows),
                ("Unique outbound endpoints", unique_connections),
                ("Processes with outbound connections", unique_processes),
                ("Suspicious beacon-like activity", beacon_findings),
                ("Suspicious connection patterns", connection_patterns),
                ("Suspicious DNS query patterns", dns_patterns),
            ]
            + [(title, data) for title, data, _suffix, _key in group_tables],
            html_path,
        )

    if geoip_cache_path and geoip_cache is not None:
        save_geoip_cache(geoip_cache_path, geoip_cache)

    if geoip_reader and geoip_reader_type == "geoip2":
        geoip_reader.close()
    elif geoip_reader and geoip_reader_type == "ip2location":
        try:
            geoip_reader.close()
        except Exception:
            pass

    if exit_code:
        sys.exit(exit_code)


if __name__ == "__main__":
    show_banner()
    main()
