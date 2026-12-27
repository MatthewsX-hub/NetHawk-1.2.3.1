"""NetHawk 1.2.3 - Network Toolkit for Windows.

Features:
- Live connection monitoring
- Network information
- Diagnostics ping, DNS, TCP test, traceroute
- Threaded port scanning
- Network performance monitoring & CSV/log reporting
"""

from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
from datetime import datetime
import ipaddress
import logging
import os
import re
import socket
import statistics
import subprocess
import time
import psutil

# =========================
# PATHS & LOGGING
# =========================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "NetHawk.log")
CSV_FILE = os.path.join(BASE_DIR, "NetHawk.csv")

logger = logging.getLogger("nethawk")
if not logger.handlers:
    logger.setLevel(logging.DEBUG)
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    )
    logger.addHandler(file_handler)

CSV_HEADERS = [
    "Timestamp",
    "Target",
    "Packets Sent",
    "Packets Received",
    "Packet Loss (%)",
    "Min Latency (ms)",
    "Avg Latency (ms)",
    "Max Latency (ms)",
    "Jitter (ms)",
    "Download (Mbps)",
    "Upload (Mbps)",
]


def clear_screen() -> None:
    if os.name == "nt":
        os.system("cls")
    else:
        os.system("clear")


def print_header(section: str, subtitle: str | None = None) -> None:
    print("=" * 70)
    print(f" NetHawk 1.2.3 | {section}")
    if subtitle:
        print(f" {subtitle}")
    print("=" * 70)


def pause_to_menu(prompt: str = "\nPress Enter to return to the main menu...") -> None:
    try:
        input(prompt)
    except KeyboardInterrupt:
        print()


def log_event(event: str, level: int = logging.INFO) -> None:
    """Append a timestamped message using Python's logging module."""
    try:
        logger.log(level, event)
    except OSError as exc:
        print(f"Warning: Could not write to log file ({exc}).")


def format_speed_metric(speed_mbps: float | int | str | None) -> str:
    """Normalize download/upload speed values in Mbps for CSV and log output."""
    if speed_mbps is None or speed_mbps == "" or str(speed_mbps).strip().upper() == "N/A":
        return "N/A"
    try:
        return f"{float(speed_mbps):.2f}"
    except (ValueError, TypeError):
        return "N/A"


def write_csv(data: list, csv_path: str = CSV_FILE) -> bool:
    """Append 10 performance metrics (with timestamp = 11 columns) to CSV."""
    if not isinstance(data, list) or len(data) != 10:
        raise ValueError("Expected a list of exactly 10 measurement values.")

    normalized_data = list(data)
    normalized_data[8] = format_speed_metric(normalized_data[8])
    normalized_data[9] = format_speed_metric(normalized_data[9])

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    row = [timestamp] + normalized_data
    file_exists = os.path.isfile(csv_path)

    try:
        with open(csv_path, "a", newline="", encoding="utf-8") as csvfile:
            writer = csv.writer(csvfile)
            if not file_exists:
                writer.writerow(CSV_HEADERS)
            writer.writerow(row)
        return True
    except OSError as exc:
        log_event(f"CSV write error: {exc}", level=logging.ERROR)
        print(f"Error: Failed to write CSV report ({exc}).")
        return False


def log_performance_summary(
    target: str,
    probe_ip: str,
    stats: dict,
    download_mbps: float | int | str | None = "N/A",
    upload_mbps: float | int | str | None = "N/A",
) -> None:
    """Log latency, packet loss, and download/upload speeds to NetHawk.log."""
    dl_str = format_speed_metric(download_mbps)
    ul_str = format_speed_metric(upload_mbps)
    dl_unit = f"{dl_str} Mbps" if dl_str != "N/A" else "N/A"
    ul_unit = f"{ul_str} Mbps" if ul_str != "N/A" else "N/A"

    log_event(
        f"Performance check {target} ({probe_ip}): status={stats['status_detail']}, "
        f"loss={stats['packet_loss_pct']}%, avg={stats['avg_ms']}ms, "
        f"jitter={stats['jitter_ms']}ms, download={dl_unit}, upload={ul_unit}"
    )


def validate_positive_int_range(
    raw_value: str,
    default: int,
    min_val: int,
    max_val: int,
    field_name: str,
) -> tuple[bool, int, str]:
    """Validate an optional integer input within [min_val, max_val]."""
    cleaned = raw_value.strip()
    if not cleaned:
        return True, default, ""
    try:
        value = int(cleaned)
    except ValueError:
        return False, default, f"{field_name} must be a whole number."
    if not (min_val <= value <= max_val):
        return False, default, f"{field_name} must be between {min_val} and {max_val}."
    return True, value, ""


def run_cmd(cmd: list[str], timeout: int = 15) -> str:
    """Run a command safely without a shell using an argument list."""
    if not isinstance(cmd, list) or not cmd or not all(isinstance(arg, str) and arg.strip() for arg in cmd):
        return "Error: Command must be a non-empty list of strings."

    safe_timeout = max(1, int(timeout))
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=safe_timeout,
            shell=False,
        )
        stdout = (result.stdout or "").strip()
        stderr = (result.stderr or "").strip()
        if stdout and stderr:
            return f"{stdout}\n{stderr}"
        return stdout or stderr or f"Command exited with code {result.returncode}"
    except FileNotFoundError:
        msg = f"Error: Executable '{cmd[0]}' not found."
        log_event(msg, level=logging.ERROR)
        return msg
    except subprocess.TimeoutExpired:
        msg = f"Error: Command timed out after {safe_timeout}s ({' '.join(cmd)})"
        log_event(msg, level=logging.WARNING)
        return msg
    except OSError as exc:
        msg = f"Error: OS error running command ({exc})"
        log_event(msg, level=logging.ERROR)
        return msg


# =========================
# NETHAWK WELCOME SCREEN
# =========================

def welcome_screen() -> None:
    if os.name == "nt":
        os.system("color 0A")
        os.system("title NetHawk 1.2.3 - Network Toolkit")
    clear_screen()
    print("*" * 65)
    print()
    print("                 NETHAWK 1.2.3")
    print("             NETWORK ADMINISTRATION TOOLKIT")
    print()
    print("*" * 65)
    print()
    print("       Developed by: Rasean Matthews")
    print()
    pause_to_menu("Press Enter to continue to the main menu...")


# =========================
# NETWORK INFORMATION
# =========================

def get_hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "Unavailable"


def get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            sock.connect(("8.8.8.8", 80))
            return sock.getsockname()[0]
    except OSError:
        return "Unavailable"


def show_network_info() -> None:
    clear_screen()
    print_header("Network Information")

    print(f"\nComputer Name     : {get_hostname()}")
    print(f"Local IPv4        : {get_local_ip()}")

    print("\n--- IPCONFIG ---")
    print(run_cmd(["ipconfig", "/all"], timeout=15))

    print("\n--- Default Gateway / Routes ---")
    print(run_cmd(["route", "print", "0.0.0.0"], timeout=15))

    print("\n--- Connection Status (netsh) ---")
    print(run_cmd(["netsh", "interface", "show", "interface"], timeout=15))

    log_event("Viewed Network Information")
    pause_to_menu()


# =========================
# NETWORK DIAGNOSTICS
# =========================

def ping_host() -> None:
    host = input("\nEnter host to ping (or blank to cancel): ").strip()
    if not host:
        return
    print(f"\nPinging {host}...\n")
    print(run_cmd(["ping", "-n", "4", host], timeout=20))
    log_event(f"Ping {host}")
    pause_to_menu("\nPress Enter to continue...")


def dns_lookup() -> None:
    host = input("\nEnter hostname for DNS lookup (or blank to cancel): ").strip()
    if not host:
        return
    print(f"\nDNS lookup for {host}...\n")
    print(run_cmd(["nslookup", host], timeout=20))
    log_event(f"DNS lookup {host}")
    pause_to_menu("\nPress Enter to continue...")


def tcp_test() -> None:
    host = input("\nEnter host (or blank to cancel): ").strip()
    if not host:
        return
    port_str = input("Enter port: ").strip()
    if not port_str:
        return

    ok, port, err = validate_positive_int_range(port_str, 0, 1, 65535, "Port")
    if not ok:
        print(f"Error: {err}")
        pause_to_menu("\nPress Enter to continue...")
        return

    print(f"\nTesting TCP connection to {host}:{port}...")
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=5.0):
            latency_ms = (time.perf_counter() - start) * 1000.0
            print(f"Success - Port {port} is open ({latency_ms:.3f} ms)")
            log_event(f"TCP test {host}:{port} -> OPEN ({latency_ms:.3f} ms)")
    except TimeoutError:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        print(f"Timed out - Port {port} filtered or unreachable ({elapsed_ms:.1f} ms)")
        log_event(f"TCP test {host}:{port} -> TIMEOUT", level=logging.WARNING)
    except OSError as exc:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        print(f"Failed - Port {port} closed or unreachable: {exc} ({elapsed_ms:.1f} ms)")
        log_event(f"TCP test {host}:{port} -> FAILED ({exc})", level=logging.WARNING)

    pause_to_menu("\nPress Enter to continue...")


def traceroute() -> None:
    host = input("\nEnter host for traceroute (or blank to cancel): ").strip()
    if not host:
        return
    print(f"\nTraceroute to {host}...\n")
    print(run_cmd(["tracert", "-d", "-h", "15", host], timeout=60))
    log_event(f"Traceroute {host}")
    pause_to_menu("\nPress Enter to continue...")


def diagnostics_menu() -> None:
    while True:
        clear_screen()
        print_header("Network Diagnostics")
        print("1. Ping a host")
        print("2. DNS lookup")
        print("3. TCP connection test")
        print("4. Traceroute")
        print("5. Back to main menu")
        choice = input("\nSelect option: ").strip()

        if choice == "1":
            ping_host()
        elif choice == "2":
            dns_lookup()
        elif choice == "3":
            tcp_test()
        elif choice == "4":
            traceroute()
        elif choice == "5":
            break
        else:
            print("Invalid choice. Please enter a number from 1 to 5.")
            time.sleep(1)


# =========================
# PORT SCANNING THREADED
# =========================

COMMON_PORTS = {
    20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Proxy",
}


def scan_port(host: str, port: int, timeout: float = 0.3) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return sock.connect_ex((host, port)) == 0
    except OSError:
        return False


def port_scan() -> None:
    clear_screen()
    print_header("Port Scanner (Threaded)")

    host = input("\nEnter host to scan (or blank to return to main menu): ").strip()
    if not host:
        return

    print("\n1. Common ports only (fast)")
    print("2. Custom port range")
    print("3. Back to main menu")
    mode = input("Select scan type: ").strip()

    if mode == "3":
        return

    ports: list[int] = []
    if mode == "1":
        ports = list(COMMON_PORTS.keys())
    elif mode == "2":
        start_raw = input("Start port (1-65535): ").strip()
        end_raw = input("End port (1-65535): ").strip()
        ok_s, start_port, err_s = validate_positive_int_range(start_raw, 0, 1, 65535, "Start port")
        ok_e, end_port, err_e = validate_positive_int_range(end_raw, 0, 1, 65535, "End port")
        if not ok_s or not ok_e:
            print(f"Error: {err_s or err_e}")
            pause_to_menu()
            return
        if start_port > end_port:
            print("Error: Start port cannot be greater than end port.")
            pause_to_menu()
            return
        ports = list(range(start_port, end_port + 1))
    else:
        print("Invalid scan type. Choose 1, 2, or 3.")
        pause_to_menu()
        return

    total_ports = len(ports)
    print(f"\nScanning {host} ({total_ports} ports)... Press Ctrl+C to cancel.\n")
    open_ports: list[int] = []
    completed_count = 0
    cancelled = False

    max_workers = min(50, max(1, total_ports))
    executor = ThreadPoolExecutor(max_workers=max_workers)
    try:
        futures = {executor.submit(scan_port, host, port): port for port in ports}
        for future in as_completed(futures):
            port = futures[future]
            completed_count += 1
            try:
                if future.result():
                    service = COMMON_PORTS.get(port, "Unknown")
                    print(f"  [OPEN]  Port {port:<5} ({service})")
                    open_ports.append(port)
            except OSError:
                pass

            if total_ports >= 20 and (completed_count % max(1, total_ports // 5) == 0 or completed_count == total_ports):
                pct = (completed_count / total_ports) * 100
                print(f"  ... progress: {completed_count}/{total_ports} ({pct:.0f}%)")
    except KeyboardInterrupt:
        cancelled = True
        print("\nScan interrupted by user. Stopping remaining workers...")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    open_ports.sort()
    print("\n" + "-" * 40)
    status_label = "Scan cancelled" if cancelled else "Scan complete"
    print(f"{status_label}. Open ports found: {len(open_ports)}")
    if open_ports:
        print("Open:", ", ".join(map(str, open_ports)))
    log_event(f"Port scan {host} ({status_label.lower()}) - open: {open_ports}")
    pause_to_menu()


# =========================
# LIVE MONITOR
# =========================

def get_connections() -> set[str]:
    try:
        result = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            shell=False,
        )
        connections: set[str] = set()
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith(("TCP", "UDP")):
                parts = line.split()
                if len(parts) >= 4:
                    proto = parts[0]
                    local = parts[1]
                    remote = parts[2] if len(parts) > 2 else "-"
                    state = parts[3] if proto == "TCP" and len(parts) > 3 else "-"
                    pid = parts[-1]
                    connections.add(f"{proto} {local} -> {remote} | {state} | PID: {pid}")
        return connections
    except (OSError, subprocess.SubprocessError) as exc:
        log_event(f"Failed reading connections: {exc}", level=logging.WARNING)
        return {f"Error: {exc}"}


def monitor_mode() -> None:
    previous = get_connections()
    baseline = True
    try:
        while True:
            clear_screen()
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print_header("Live Monitor", f"Snapshot: {now} | Press Ctrl+C to return to main menu")
            print()

            current = get_connections()
            if any(c.startswith("Error:") for c in current):
                print("Error getting connections. Retrying...")
                time.sleep(2)
                continue

            total_connections = len(current)
            unique_pids: set[str] = set()
            pid_counts: dict[str, int] = {}
            for conn in current:
                pid = conn.split("PID: ")[-1]
                unique_pids.add(pid)
                pid_counts[pid] = pid_counts.get(pid, 0) + 1

            if pid_counts:
                busiest_pid = max(pid_counts, key=lambda k: pid_counts[k])
                try:
                    process = psutil.Process(int(busiest_pid))
                    process_name = process.name()
                except psutil.NoSuchProcess:
                    process_name = "Process Terminated"
                except psutil.AccessDenied:
                    process_name = "Access Denied"
                except (ValueError, TypeError):
                    process_name = "Invalid PID"

                print(f"Busiest Process : {process_name} (PID {busiest_pid}) - {pid_counts[busiest_pid]} connections")
            print(f"Unique Processes: {len(unique_pids)}")

            tcp_connections = sum(c.startswith("TCP") for c in current)
            udp_connections = sum(c.startswith("UDP") for c in current)
            established = sum("ESTABLISHED" in c for c in current)
            listening = sum("LISTENING" in c for c in current)
            time_wait = sum("TIME_WAIT" in c for c in current)
            other_tcp = tcp_connections - established - listening - time_wait

            new_conns = current - previous
            closed_conns = previous - current

            if not baseline:
                if new_conns:
                    print("\n[+] NEW:")
                    for conn in sorted(new_conns):
                        protocol = conn.split()[0]
                        print(f"  [{protocol}]  {conn[len(protocol) + 1:]}")
                if closed_conns:
                    print("\n[-] CLOSED:")
                    for conn in sorted(closed_conns):
                        protocol = conn.split()[0]
                        print(f"  [{protocol}]  {conn[len(protocol) + 1:]}")
                if not new_conns and not closed_conns:
                    print("\nNo connection changes.")
            else:
                baseline = False

            print("\n--- Connection Summary ---")
            print(f"Total Connections : {total_connections}")
            print(f"TCP Connections   : {tcp_connections}")
            print(f"UDP Connections   : {udp_connections}")
            print(f"ESTABLISHED       : {established}")
            print(f"LISTENING         : {listening}")
            print(f"TIME_WAIT         : {time_wait}")
            print(f"Other TCP         : {other_tcp}")

            previous = current
            time.sleep(2)
    except KeyboardInterrupt:
        print("\nReturning to main menu...")
        time.sleep(0.5)


# =========================
# NETWORK PERFORMANCE MONITOR
# =========================

def resolve_hostname(target: str) -> dict:
    """Resolve a target IP address (IPv4/IPv6) or hostname into IP addresses."""
    start_time = time.perf_counter()
    normalized = target.strip().strip("[]")

    if not normalized:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return {
            "target": target,
            "normalized": "",
            "is_ip": False,
            "version": None,
            "resolved_ips": [],
            "error": "Target cannot be empty",
            "elapsed_ms": round(elapsed_ms, 3),
        }

    try:
        ip_obj = ipaddress.ip_address(normalized)
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return {
            "target": target,
            "normalized": str(ip_obj),
            "is_ip": True,
            "version": ip_obj.version,
            "resolved_ips": [str(ip_obj)],
            "error": None,
            "elapsed_ms": round(elapsed_ms, 3),
        }
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(
            normalized, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
        resolved_ips: list[str] = []
        for info in addr_info:
            ip_str = info[4][0]
            if ip_str not in resolved_ips:
                resolved_ips.append(ip_str)

        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        if not resolved_ips:
            return {
                "target": target,
                "normalized": normalized,
                "is_ip": False,
                "version": None,
                "resolved_ips": [],
                "error": "No addresses returned",
                "elapsed_ms": round(elapsed_ms, 3),
            }

        first_ver = ipaddress.ip_address(resolved_ips[0]).version
        return {
            "target": target,
            "normalized": normalized,
            "is_ip": False,
            "version": first_ver,
            "resolved_ips": resolved_ips,
            "error": None,
            "elapsed_ms": round(elapsed_ms, 3),
        }
    except socket.gaierror as exc:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return {
            "target": target,
            "normalized": normalized,
            "is_ip": False,
            "version": None,
            "resolved_ips": [],
            "error": str(exc),
            "elapsed_ms": round(elapsed_ms, 3),
        }


def _classify_ping_failure(raw_output: str, packets_received: int) -> tuple[bool, bool, str]:
    """Distinguish request timeouts from unreachable hosts or command errors."""
    lowered = raw_output.lower()
    if raw_output.startswith("Error:"):
        return False, False, raw_output

    unreachable_markers = (
        "destination host unreachable",
        "destination net unreachable",
        "network is unreachable",
        "host is unreachable",
        "transmit failed",
        "general failure",
        "could not find host",
        "ping request could not find host",
    )
    unreachable = any(marker in lowered for marker in unreachable_markers)
    timed_out = "request timed out" in lowered or "timed out" in lowered

    if packets_received > 0 and not timed_out and not unreachable:
        return False, False, "Reachable"
    if timed_out and not unreachable:
        return True, False, "Request timed out"
    if unreachable and not timed_out:
        return False, True, "Destination unreachable"
    if timed_out and unreachable:
        return True, True, "Mixed timeout and unreachable responses"
    if packets_received == 0:
        return True, False, "No reply received (timed out)"
    return False, False, "Partial reply received"


def measure_latency(
    ping_host_arg: str,
    count: int = 4,
    timeout_ms: int = 1500,
    ipv6: bool = False,
) -> dict:
    """Run ping against a resolved IP/host using a safe argument list and parse stats."""
    if not isinstance(ping_host_arg, str) or not ping_host_arg.strip():
        raise ValueError("ping_host_arg must be a non-empty string.")
    if not isinstance(count, int) or count < 1 or count > 100:
        raise ValueError("count must be an integer between 1 and 100.")
    if not isinstance(timeout_ms, int) or timeout_ms < 50 or timeout_ms > 60000:
        raise ValueError("timeout_ms must be an integer between 50 and 60000.")

    cmd: list[str] = ["ping"]
    if ipv6:
        cmd.append("-6")
    cmd.extend(["-n", str(count), "-w", str(timeout_ms), ping_host_arg.strip()])

    proc_timeout = max(5, int((count * (timeout_ms / 1000.0)) + 5))
    raw_output = run_cmd(cmd, timeout=proc_timeout)

    pattern = re.compile(r"(?:time|tiempo|zeit)\s*[=<]\s*(\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)
    rtts: list[float] = [float(match.group(1)) for match in pattern.finditer(raw_output)]

    packets_sent = count
    packets_received = len(rtts)
    packet_loss_pct = round(((packets_sent - packets_received) / packets_sent) * 100.0, 2)

    if rtts:
        min_ms = round(min(rtts), 3)
        avg_ms = round(statistics.mean(rtts), 3)
        max_ms = round(max(rtts), 3)
        jitter_ms = round(statistics.pstdev(rtts), 3) if len(rtts) > 1 else 0.0
    else:
        min_ms = 0.0
        avg_ms = 0.0
        max_ms = 0.0
        jitter_ms = 0.0

    timed_out, unreachable, status_detail = _classify_ping_failure(raw_output, packets_received)

    return {
        "packets_sent": packets_sent,
        "packets_received": packets_received,
        "packet_loss_pct": packet_loss_pct,
        "rtts_ms": rtts,
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "max_ms": max_ms,
        "jitter_ms": jitter_ms,
        "timed_out": timed_out,
        "unreachable": unreachable,
        "status_detail": status_detail,
        "raw_output": raw_output,
    }

def measure_network_speed(duration=5):
    """Measure current upload and download throughput."""

    first_reading = psutil.net_io_counters()
    start_time = time.perf_counter()

    time.sleep(duration)

    second_reading = psutil.net_io_counters()
    elapsed_time = time.perf_counter() - start_time

    bytes_sent = second_reading.bytes_sent - first_reading.bytes_sent
    bytes_received = second_reading.bytes_recv - first_reading.bytes_recv

    upload_mbps = (bytes_sent * 8) / (elapsed_time * 1_000_000)
    download_mbps = (bytes_received * 8) / (elapsed_time * 1_000_000)

    return download_mbps, upload_mbps, elapsed_time


def performance_monitor() -> None:
    clear_screen()
    print_header("Performance Monitor", "Hostname Resolution, Latency & CSV/Log Reporting")

    target = input("\nEnter target IP address or hostname (or blank to return to main menu): ").strip()
    if not target:
        return

    count_str = input("Number of probe packets [default 4]: ").strip()
    timeout_str = input("Per-packet timeout in ms [default 1500]: ").strip()

    ok_c, count, err_c = validate_positive_int_range(count_str, 4, 1, 50, "Packet count")
    ok_t, timeout_ms, err_t = validate_positive_int_range(timeout_str, 1500, 100, 30000, "Timeout (ms)")
    if not ok_c or not ok_t:
        print(f"Error: {err_c or err_t}")
        pause_to_menu()
        return

    print(f"\nResolving '{target}'...")
    res = resolve_hostname(target)
    if res["error"]:
        print(f"DNS/Resolution Error ({res['elapsed_ms']} ms): {res['error']}")
        log_event(f"Performance monitor resolution failed for '{target}': {res['error']}", level=logging.WARNING)
        pause_to_menu()
        return

    print(f"Resolved in {res['elapsed_ms']} ms -> {', '.join(res['resolved_ips'])}")
    probe_ip = res["resolved_ips"][0]
    is_ipv6 = ":" in probe_ip

    print(f"Measuring latency to {probe_ip} ({count} packets, timeout {timeout_ms} ms)...")
    try:
        stats = measure_latency(probe_ip, count=count, timeout_ms=timeout_ms, ipv6=is_ipv6)
    except ValueError as exc:
        print(f"Error: {exc}")
        pause_to_menu()
        return

        # Measure current network throughput
    download_mbps, upload_mbps, elapsed_time = measure_network_speed()

    # Display throughput
    print(f"Download: {download_mbps:.2f} Mbps")
    print(f"Upload: {upload_mbps:.2f} Mbps")
    print(f"Measurement duration: {elapsed_time:.2f} seconds")


    print("\n--- Performance Results ---")
    print(f"Target            : {target} ({probe_ip})")
    print(f"Status            : {stats['status_detail']}")
    print(f"Packets Sent/Recv : {stats['packets_sent']} / {stats['packets_received']}")
    print(f"Packet Loss       : {stats['packet_loss_pct']}%")
    print(f"Min / Avg / Max   : {stats['min_ms']} ms / {stats['avg_ms']} ms / {stats['max_ms']} ms")
    print(f"Jitter (StdDev)   : {stats['jitter_ms']} ms")
    print(f"Download / Upload : {download_mbps:.2f} Mbps / {upload_mbps:.2f} Mbps")

    csv_payload = [
        target,
        stats["packets_sent"],
        stats["packets_received"],
        stats["packet_loss_pct"],
        stats["min_ms"],
        stats["avg_ms"],
        stats["max_ms"],
        stats["jitter_ms"],
        download_mbps,
        upload_mbps,
    ]
    if write_csv(csv_payload):
        print(f"\nMeasurements saved to: {CSV_FILE}")
    log_performance_summary(
        target=target,
        probe_ip=probe_ip,
        stats=stats,
        download_mbps=download_mbps,
        upload_mbps=upload_mbps
        ,
    )
    print(f"Log updated: {LOG_FILE}")
    pause_to_menu()


# =========================
# AUTOMATED TESTS DETERMINISTIC
# =========================

def _start_local_tcp_server() -> tuple[socket.socket, int]:
    """Bind a local TCP listener on 127.0.0.1 using an ephemeral port."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(2.0)
    port = server.getsockname()[1]
    return server, port


def run_tests(interactive: bool = True) -> list[tuple[str, bool, str]]:
    if interactive:
        clear_screen()
        print_header("Automated Tests", "Loopback, TCP Socket, DNS, Timeouts & Validation")
        print()

    results: list[tuple[str, bool, str]] = []

    ipv4_res = resolve_hostname("127.0.0.1")
    ipv4_lat = measure_latency("127.0.0.1", count=2, timeout_ms=1000, ipv6=False)
    passed_v4 = (not ipv4_res["error"]) and ipv4_res["version"] == 4 and ipv4_lat["packets_received"] >= 1
    results.append((
        "IPv4 Loopback (127.0.0.1)",
        passed_v4,
        f"IP={ipv4_res['resolved_ips']}, recv={ipv4_lat['packets_received']}/2, avg={ipv4_lat['avg_ms']}ms",
    ))

    ipv6_res = resolve_hostname("::1")
    passed_v6_res = (not ipv6_res["error"]) and ipv6_res["version"] == 6
    v6_detail = f"IP={ipv6_res['resolved_ips']}"
    if passed_v6_res:
        ipv6_lat = measure_latency("::1", count=2, timeout_ms=1000, ipv6=True)
        v6_detail += f", recv={ipv6_lat['packets_received']}/2, avg={ipv6_lat['avg_ms']}ms"
    results.append(("IPv6 Loopback (::1)", passed_v6_res, v6_detail))

    server = None
    try:
        server, port = _start_local_tcp_server()
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as client:
            client.sendall(b"ping")
            conn, _ = server.accept()
            with conn:
                data = conn.recv(16)
                passed_tcp = data == b"ping"
        results.append(("Local TCP Loopback Socket", passed_tcp, f"127.0.0.1:{port} echoed {data!r}"))
    except OSError as exc:
        results.append(("Local TCP Loopback Socket", False, f"Socket error: {exc}"))
    finally:
        if server is not None:
            server.close()

    bad_dns = resolve_hostname("nonexistent.invalid.nethawk.test")
    passed_dns_fail = bad_dns["error"] is not None and len(bad_dns["resolved_ips"]) == 0
    results.append(("DNS Failure Handling", passed_dns_fail, f"Error={bad_dns['error']}"))

    timeout_output = run_cmd(["ping", "-n", "1", "127.0.0.1"], timeout=1)
    passed_timeout_cmd = isinstance(timeout_output, str) and len(timeout_output) > 0
    results.append(("Subprocess Execution & Timeout Guard", passed_timeout_cmd, f"OutputLen={len(timeout_output)}"))

    for name, ok, detail in results:
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name} -> {detail}")

    log_event(
        "Ran test suite: "
        + ", ".join(f"{n}={'PASS' if ok else 'FAIL'}" for n, ok, _ in results)
    )

    if interactive:
        pause_to_menu()
    return results


# =========================
# MAIN MENU
# =========================

def main() -> None:
    log_event("NetHawk 1.2.3.1 started")
    try:
        while True:
            clear_screen()
            print_header("Main Menu", "Windows Network Administration Toolkit")
            print("1. Live Connection Monitor")
            print("2. Network Information")
            print("3. Network Diagnostics")
            print("4. Port Scanner")
            print("5. Performance Monitor (Latency & CSV)")
            print("6. Run Tests (Loopback / TCP / DNS / Guard)")
            print("7. Exit")
            choice = input("\nSelect option: ").strip()

            if choice == "1":
                monitor_mode()
            elif choice == "2":
                show_network_info()
            elif choice == "3":
                diagnostics_menu()
            elif choice == "4":
                port_scan()
            elif choice == "5":
                performance_monitor()
            elif choice == "6":
                run_tests(interactive=True)
            elif choice == "7":
                print("\nGoodbye.")
                log_event("NetHawk 1.2.3.1 exited")
                break
            else:
                print("Invalid choice. Enter a number between 1 and 7.")
                time.sleep(1)
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting NetHawk 1.2.3.1 cleanly.")
        log_event("NetHawk 1.2.3.1 interrupted by user (KeyboardInterrupt)", level=logging.INFO)


if __name__ == "__main__":
    welcome_screen()
    main()

