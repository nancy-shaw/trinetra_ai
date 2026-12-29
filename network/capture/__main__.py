"""Command-line entry point for the capture package.

Usage:
  python3 -m capture interfaces
  python3 -m capture discover
  sudo python3 -m capture live
  python3 -m capture replay capture/recordings/demo_backup.pcap
  python3 -m capture mock-api --port 8000
  python3 -m capture generate-pcaps
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

from .config import list_available_interfaces, load_config, resolve_interface
from .discovery import ArpScanner, DeviceRegistry
from .pipeline import CapturePipeline


def _setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def cmd_interfaces(_args: argparse.Namespace) -> int:
    interfaces = list_available_interfaces()
    if not interfaces:
        print("No interfaces detected.")
        return 1
    print("Available network interfaces:")
    for info in interfaces:
        print(f"  - {info['name']:<24} ip={info['ip'] or 'none':<16} mac={info['mac']}")
    return 0


def cmd_discover(args: argparse.Namespace) -> int:
    cfg = load_config(args.config, api_url_override=args.api_url, api_mode_override=args.api_mode)
    try:
        iface = resolve_interface(args.interface or cfg.interface, cfg.gateway_ip, cfg.subnet)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    registry = DeviceRegistry(trusted_macs=cfg.trusted_mac_set)
    scanner = ArpScanner(subnet=cfg.subnet, interface=iface, registry=registry)
    print(f"Scanning subnet {cfg.subnet} on interface '{iface}'...")
    try:
        devices = scanner.scan_once()
    except PermissionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(devices, indent=2))
    print(f"Total devices found: {len(devices)}")
    return 0


def cmd_live(args: argparse.Namespace) -> int:
    cfg = load_config(args.config, api_url_override=args.api_url, api_mode_override=args.api_mode)
    try:
        iface = resolve_interface(args.interface or cfg.interface, cfg.gateway_ip, cfg.subnet)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.no_backup:
        cfg.live_backup_pcap = ""

    pipeline = CapturePipeline(config=cfg, replay_mode=False)
    scanner = ArpScanner(
        subnet=cfg.subnet,
        interface=iface,
        registry=pipeline.registry,
        on_device=lambda d: pipeline.api_client.send_device(d),
    )
    pipeline.scanner = scanner

    try:
        pipeline.run_live(interface=iface)
    except PermissionError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        pipeline.api_client.close()
    return 0


def cmd_replay(args: argparse.Namespace) -> int:
    cfg = load_config(args.config, api_url_override=args.api_url, api_mode_override=args.api_mode)
    pipeline = CapturePipeline(config=cfg, replay_mode=True)
    try:
        summary = pipeline.replay_pcap(Path(args.pcap))
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        pipeline.api_client.close()

    print(json.dumps(summary, indent=2))
    return 0


def cmd_export_csv(args: argparse.Namespace) -> int:
    from .export_csv import export_pcap_to_csv

    cfg = load_config(args.config)
    try:
        count = export_pcap_to_csv(
            pcap_path=args.pcap,
            csv_path=args.output,
            gateway_ip=cfg.gateway_ip,
            gateway_mac=cfg.gateway_mac,
        )
    except FileNotFoundError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(f"Exported {count} labeled flow row(s) to {args.output}")
    return 0


def cmd_mock_api(args: argparse.Namespace) -> int:
    import uvicorn

    from .mock_api import app

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


def cmd_generate_pcaps(args: argparse.Namespace) -> int:
    from .generate_pcaps import generate_all

    paths = generate_all(args.output_dir)
    for label, path in paths.items():
        print(f"Generated {label}: {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python3 -m capture",
        description="TRINETRA Network & Data - capture, discovery, detection, replay, and ML CSV export CLI.",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_if = sub.add_parser("interfaces", help="List available network interfaces.")
    p_if.set_defaults(func=cmd_interfaces)

    p_disc = sub.add_parser("discover", help="Run a one-shot ARP scan of the test subnet.")
    p_disc.add_argument("--config", help="Path to config.yaml")
    p_disc.add_argument("--interface", help="Override interface name")
    p_disc.add_argument("--api-url", help="Override API_URL")
    p_disc.add_argument("--api-mode", choices=("trinetra", "legacy"), help="Override API mode")
    p_disc.set_defaults(func=cmd_discover)

    p_live = sub.add_parser("live", help="Start live packet capture, discovery, and detection.")
    p_live.add_argument("--config", help="Path to config.yaml")
    p_live.add_argument("--interface", help="Override interface name")
    p_live.add_argument("--api-url", help="Override API_URL")
    p_live.add_argument("--api-mode", choices=("trinetra", "legacy"), help="Override API mode (default: config.yaml)")
    p_live.add_argument("--no-backup", action="store_true", help="Disable writing live_backup.pcap")
    p_live.set_defaults(func=cmd_live)

    p_rep = sub.add_parser("replay", help="Replay a .pcap/.pcapng file through the same pipeline.")
    p_rep.add_argument("pcap", help="Path to .pcap or .pcapng file")
    p_rep.add_argument("--config", help="Path to config.yaml")
    p_rep.add_argument("--api-url", help="Override API_URL")
    p_rep.add_argument("--api-mode", choices=("trinetra", "legacy"), help="Override API mode (default: config.yaml)")
    p_rep.set_defaults(func=cmd_replay)

    p_csv = sub.add_parser("export-csv", help="Export a .pcap/.pcapng file to the 20-column common traffic CSV format.")
    p_csv.add_argument("pcap", help="Input .pcap or .pcapng file")
    p_csv.add_argument("-o", "--output", default="exports/traffic_for_ml.csv", help="Output CSV path")
    p_csv.add_argument("--config", help="Path to config.yaml")
    p_csv.set_defaults(func=cmd_export_csv)

    p_api = sub.add_parser("mock-api", help="Start the standalone mock backend API (supports both trinetra & legacy).")
    p_api.add_argument("--host", default="127.0.0.1")
    p_api.add_argument("--port", type=int, default=8000)
    p_api.set_defaults(func=cmd_mock_api)

    p_gen = sub.add_parser("generate-pcaps", help="Generate synthetic test and demo .pcap files.")
    p_gen.add_argument("--output-dir", default=None, help="Output directory (default: capture/recordings)")
    p_gen.set_defaults(func=cmd_generate_pcaps)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
