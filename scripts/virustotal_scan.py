#!/usr/bin/env python3
"""Automated Live VirusTotal Multi-Engine Scanner & Dynamic Badge Updater for GitHub Actions."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request


def vt_req(url: str, vt_key: str, method: str = "GET", data: bytes | None = None) -> dict:
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"x-apikey": vt_key, "Accept": "application/json", "User-Agent": "NBAStreet-VT-Action/1.0"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def main() -> int:
    targets = sorted(pathlib.Path("scan_targets").glob("NBA-Street-Launcher.*"))
    if not targets:
        print("No NBA-Street-Launcher.* asset found in scan_targets.")
        return 0

    pkg = targets[0]
    sha256 = hashlib.sha256(pkg.read_bytes()).hexdigest()
    size_b = pkg.stat().st_size
    vt_gui_url = f"https://www.virustotal.com/gui/file/{sha256}/detection"
    vt_key = (os.environ.get("VT_API_KEY") or "").strip()
    repo = os.environ["GITHUB_REPO"]
    is_schedule = os.environ.get("GITHUB_EVENT_NAME") == "schedule"
    now_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if not vt_key:
        raise RuntimeError("VT_API_KEY repository secret is missing.")

    analysis_id = None
    fdoc = None
    try:
        fdoc = vt_req(f"https://www.virustotal.com/api/v3/files/{sha256}", vt_key)
        # Trigger a fresh re-analysis on daily schedule or manual workflow_dispatch (or if no stats yet)
        stats_now = ((fdoc.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        tot_now = sum(int(stats_now.get(k, 0)) for k in ("harmless", "undetected", "malicious", "suspicious"))
        if is_schedule or tot_now == 0:
            print("Triggering fresh live VirusTotal re-analysis...")
            re_an = vt_req(f"https://www.virustotal.com/api/v3/files/{sha256}/analyse", vt_key, method="POST")
            analysis_id = (re_an.get("data") or {}).get("id")
        else:
            print(f"Found fresh VirusTotal report for {sha256[:12]} ({tot_now} engines).")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        print(f"Uploading {pkg.name} ({size_b:,} B) to VirusTotal API v3...")
        up_url = "https://www.virustotal.com/api/v3/files"
        if size_b > 31 * 1024 * 1024:
            up_url = vt_req("https://www.virustotal.com/api/v3/files/upload_url", vt_key)["data"]
        res_raw = subprocess.run(
            ["curl", "-sS", "-X", "POST", up_url, "-H", f"x-apikey: {vt_key}", "-F", f"file=@{pkg}"],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        analysis_id = (json.loads(res_raw).get("data") or {}).get("id")

    malicious = None
    total_engines = None
    clean_engines = None
    if analysis_id:
        for i in range(36):
            time.sleep(8)
            an = vt_req(f"https://www.virustotal.com/api/v3/analyses/{analysis_id}", vt_key)
            attrs = (an.get("data") or {}).get("attributes") or {}
            stats = attrs.get("stats") or {}
            cur_tot = sum(int(stats.get(k, 0)) for k in ("harmless", "undetected", "malicious", "suspicious"))
            print(f"  poll {i + 1}: status={attrs.get('status')} engines={cur_tot}", flush=True)
            if attrs.get("status") == "completed" and cur_tot > 0:
                malicious = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
                clean_engines = int(stats.get("harmless", 0)) + int(stats.get("undetected", 0))
                total_engines = cur_tot
                break

    if total_engines is None:
        fdoc = vt_req(f"https://www.virustotal.com/api/v3/files/{sha256}", vt_key)
        stats = ((fdoc.get("data") or {}).get("attributes") or {}).get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0)) + int(stats.get("suspicious", 0))
        clean_engines = int(stats.get("harmless", 0)) + int(stats.get("undetected", 0))
        total_engines = malicious + clean_engines

    color = "brightgreen" if malicious == 0 else ("yellow" if malicious <= 2 else "red")
    badge = {
        "schemaVersion": 1,
        "label": "VirusTotal (70+ AV Engines)",
        "message": f"{malicious} / {total_engines} detections · {now_utc}",
        "color": color,
    }
    pathlib.Path("security").mkdir(parents=True, exist_ok=True)
    pathlib.Path("security/vt-badge.json").write_text(json.dumps(badge, indent=2) + "\n", encoding="utf-8")

    badge_ep = f"https://raw.githubusercontent.com/{repo}/main/security/vt-badge.json"
    shields_url = f"https://img.shields.io/endpoint?url={badge_ep}&cacheSeconds=300"

    readme_lines = [
        "# NBA Street Vol. 2: Definitive Edition — Official Release CDN",
        "",
        f"[![VirusTotal Live Scan]({shields_url})]({vt_gui_url})",
        f"[![Daily VirusTotal Re-Scan](https://github.com/{repo}/actions/workflows/release-security-scan.yml/badge.svg)](https://github.com/{repo}/actions/workflows/release-security-scan.yml)",
        "",
        "This repository hosts the unified **`NBA-Street-Launcher.zip`** (`NBA Street.exe` + official Authenticode-signed Python runtime) Windows launcher and Ed25519-signed, AES-256-GCM encrypted release patch assets.",
        "",
        "## 🛡️ Live VirusTotal Multi-Engine Report (Always Up To Date)",
        f"Every release — **plus an automated daily re-analysis cron** — submits `{pkg.name}` directly to **[VirusTotal]({vt_gui_url})** ({total_engines} independent antivirus engines including Bitdefender, Kaspersky, CrowdStrike, Malwarebytes, ESET, SentinelOne, Sophos, and Microsoft) and updates the live badge above:",
        "",
        f"- **Live VirusTotal Result:** **`{malicious} / {total_engines}` engines flagged** (`{clean_engines}` clean · verified `{now_utc}`)",
        f"- **Verify Package Live on VirusTotal.com:** [{vt_gui_url}]({vt_gui_url})",
        f"- **Package File:** `{pkg.name}` (`{size_b:,}` bytes) · **SHA-256:** `{sha256}`",
        "",
        "> **Closed Private QA Notice:** Game build patches hosted here are encrypted (`AES-256-GCM`) and require signing in with an authorized Discord `@Private QA Tester` account inside `NBA Street.exe`. No copyrighted GameCube ROMs or retail disc images are hosted in this repository.",
        "",
    ]
    pathlib.Path("README.md").write_text("\n".join(readme_lines), encoding="utf-8")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as sf:
            sf.write(
                f"### 🛡️ VirusTotal Live Multi-Engine Scan\n"
                f"- **Package:** `{pkg.name}` (`{size_b:,}` B)\n"
                f"- **SHA-256:** `{sha256}`\n"
                f"- **Result:** **`{malicious} / {total_engines}` detections** (`{clean_engines}` clean)\n"
                f"- **Live Public Report:** [{vt_gui_url}]({vt_gui_url})\n"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
