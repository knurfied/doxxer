#!/usr/bin/env python3
"""
ip_info.py

Usage:
  python3 ip_info.py [IP-or-hostname] [-o output.txt] [-j output.json]

Behavior:
 - Accepts an IP address or hostname (or none to use your public IP).
 - Resolves hostnames to an IP and attempts reverse-DNS.
 - Queries multiple public IP/geolocation APIs (ipwhois.app, ip-api.com, ipinfo.io, ipify fallback).
 - Merges results using a corroboration-first rule so each field has only one chosen value.
 - Writes a .txt file with the exact format you requested and prints it.
 - Optionally writes a JSON file with the merged data (use -j).
 - Opens the generated text file with the system default application (where supported).
 - On Windows, attempts to collect saved WiFi profile names and their stored key/Authentication and append them to the text output (best-effort).
"""
from __future__ import annotations
import argparse
import json
import socket
import sys
import time
from collections import Counter, defaultdict
from typing import Dict, List, Optional
import os
import subprocess
import platform

try:
    import requests
except Exception:
    requests = None
    import urllib.request as urllib_req
    import urllib.error as urllib_err

# ---------- HTTP helper ----------
def http_get_json(url: str, timeout: float = 8.0) -> Optional[dict]:
    try:
        if requests:
            r = requests.get(url, timeout=timeout)
            r.raise_for_status()
            return r.json()
        else:
            with urllib_req.urlopen(url, timeout=timeout) as resp:
                return json.load(resp)
    except Exception:
        return None

# ---------- Resolve helpers ----------
def looks_like_ip(s: str) -> bool:
    try:
        socket.inet_aton(s)
        return True
    except Exception:
        return False

def resolve_to_ip(target: str) -> Optional[str]:
    if not target:
        return None
    if looks_like_ip(target):
        return target
    try:
        return socket.gethostbyname(target)
    except Exception:
        return None

def reverse_dns(ip: str) -> Optional[str]:
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return None

# ---------- API queries ----------
def query_ipwhois(ip: str) -> Optional[dict]:
    # ipwhois.app
    url = f"https://ipwhois.app/json/{ip}" if ip else "https://ipwhois.app/json/"
    return http_get_json(url)

def query_ip_api(ip: str) -> Optional[dict]:
    # ip-api.com (HTTP)
    url = f"http://ip-api.com/json/{ip}?fields=status,message,query,city,regionName,zip,country,continent,isp,org,reverse,proxy,hosting"
    return http_get_json(url)

def query_ipinfo(ip: str) -> Optional[dict]:
    # ipinfo.io - works without token with limited fields
    url = f"https://ipinfo.io/{ip}/json" if ip else "https://ipinfo.io/json"
    return http_get_json(url)

def query_ipify() -> Optional[dict]:
    # to learn caller's public IP
    url = "https://api.ipify.org?format=json"
    return http_get_json(url)

# ---------- Merge / corroboration ----------
# Fields we will attempt to collect and the mapping from API responses:
FIELD_KEYS = [
    "ip",
    "isp",
    "hostname",
    "vpn",        # Yes/No/Unknown
    "city",
    "state",
    "zip",
    "country",
    "continent",
    "area_code",  # rarely available
]

# Provider priority when no corroboration (highest to lowest)
PROVIDER_PRIORITY = ["ipwhois", "ip-api", "ipinfo"]

def extract_from_ipwhois(raw: dict) -> dict:
    if not isinstance(raw, dict):
        return {}
    return {
        "ip": raw.get("ip") or raw.get("query"),
        "isp": raw.get("isp") or raw.get("org") or raw.get("company"),
        "hostname": raw.get("hostname") or raw.get("reverse"),
        "city": raw.get("city"),
        "state": raw.get("region") or raw.get("region_name"),
        "zip": raw.get("postal") or raw.get("postal_code") or raw.get("zip"),
        "country": raw.get("country"),
        "continent": raw.get("continent"),
        "area_code": raw.get("area_code") or raw.get("areacode"),
        # ipwhois has 'proxy'/'vpn' sometimes or 'security' block
        "vpn_raw": raw.get("vpn") if "vpn" in raw else raw.get("proxy") if "proxy" in raw else None,
        "hosting_raw": raw.get("hosting") if "hosting" in raw else None,
    }

def extract_from_ip_api(raw: dict) -> dict:
    if not isinstance(raw, dict):
        return {}
    return {
        "ip": raw.get("query"),
        "isp": raw.get("isp") or raw.get("org"),
        "hostname": raw.get("reverse"),
        "city": raw.get("city"),
        "state": raw.get("regionName") or raw.get("region"),
        "zip": raw.get("zip"),
        "country": raw.get("country"),
        "continent": raw.get("continent"),
        "area_code": None,
        "vpn_raw": raw.get("proxy"),
        "hosting_raw": raw.get("hosting"),
    }

def extract_from_ipinfo(raw: dict) -> dict:
    if not isinstance(raw, dict):
        return {}
    # ipinfo returns 'org' like "AS12345 ISP Name"
    org = raw.get("org")
    isp = None
    if isinstance(org, str):
        # take everything after ASxxxxx if present, else whole org
        parts = org.split(" ", 1)
        isp = parts[1] if len(parts) > 1 else org
    return {
        "ip": raw.get("ip"),
        "isp": isp or raw.get("company") or raw.get("isp"),
        "hostname": raw.get("hostname") or raw.get("reverse"),
        "city": raw.get("city"),
        "state": raw.get("region"),
        "zip": raw.get("postal"),
        "country": raw.get("country"),
        "continent": raw.get("continent"),
        "area_code": None,
        "vpn_raw": None,
        "hosting_raw": None,
    }

def yesno_from_raw_flag(val) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, bool):
        return "Yes" if val else "No"
    sval = str(val).strip().lower()
    if sval in ("true", "yes", "y", "1", "1.0"):
        return "Yes"
    if sval in ("false", "no", "n", "0", "0.0"):
        return "No"
    # unknown textual values like "likely" -> None
    return None

def choose_field_value(collected: List[Optional[str]], providers: List[str]) -> str:
    """
    - If any non-empty value appears >=2 times among collected values, return that (corroboration).
    - Else take the first non-empty value according to provider priority.
    - Else return empty string.
    'collected' must be aligned with providers list.
    """
    # normalize: strip strings
    norm_vals = []
    for v in collected:
        if v is None:
            norm_vals.append(None)
        elif isinstance(v, str):
            s = v.strip()
            norm_vals.append(s if s != "" else None)
        else:
            norm_vals.append(str(v).strip())
    # count non-empty
    counts = Counter([v for v in norm_vals if v is not None])
    # if any value occurs >=2, pick the most common
    for val, cnt in counts.most_common():
        if cnt >= 2:
            return val
    # otherwise use provider priority
    for p in PROVIDER_PRIORITY:
        for idx, prov in enumerate(providers):
            if prov == p:
                val = norm_vals[idx]
                if val:
                    return val
    # fallback: first non-empty value in order
    for v in norm_vals:
        if v:
            return v
    return ""

def choose_yesno_flag(vpn_candidates: List[Optional[str]], providers: List[str]) -> str:
    # vpn_candidates contains values "Yes"/"No"/None or raw booleans/strings
    normalized = []
    for v in vpn_candidates:
        if v is None:
            normalized.append(None)
        elif isinstance(v, str):
            vv = v.strip().lower()
            if vv in ("yes", "y", "true", "1"):
                normalized.append("Yes")
            elif vv in ("no", "n", "false", "0"):
                normalized.append("No")
            else:
                normalized.append(None)
        elif isinstance(v, bool):
            normalized.append("Yes" if v else "No")
        else:
            normalized.append(None)
    counts = Counter([x for x in normalized if x is not None])
    if not counts:
        # none of providers gave a clear yes/no -> Unknown
        return "Unknown"
    # if majority says Yes or No, return that
    most, cnt = counts.most_common(1)[0]
    if cnt >= 2:
        return most
    # no majority: prefer provider priority
    for p in PROVIDER_PRIORITY:
        for idx, prov in enumerate(providers):
            if prov == p:
                val = normalized[idx]
                if val:
                    return val
    # fallback to most common single value
    return most

# ---------- Build output ----------
def build_address(city: str, state: str, country: str, zipc: str) -> str:
    parts = [p for p in (city, state, country, zipc) if p]
    return ", ".join(parts)


def collect_wifi_info() -> List[Dict[str, str]]:
    """
    Best-effort collection of saved WiFi profiles and their keys on Windows using netsh.
    Returns a list of dicts: {"ssid": ..., "password": ..., "authentication": ...}
    """
    results: List[Dict[str, str]] = []
    if platform.system().lower() != "windows":
        return results

    try:
        out = subprocess.check_output(["netsh", "wlan", "show", "profiles"], stderr=subprocess.DEVNULL)
        data = out.decode("utf-8", errors="backslashreplace").splitlines()
    except Exception:
        return results

    profiles = []
    for line in data:
        # English: "    All User Profile     : <name>"
        # French:  "    Profil Tous les utilisateurs     : <name>"
        if ":" in line:
            left, right = line.split(":", 1)
            if "all user profile" in left.lower() or "profil" in left.lower():
                name = right.strip()
                if name:
                    profiles.append(name)

    # de-duplicate and filter invalid names
    seen = set()
    profiles_clean = []
    for p in profiles:
        if "\\" in p:
            continue
        if p in seen:
            continue
        seen.add(p)
        profiles_clean.append(p)

    for profile in profiles_clean:
        ssid = profile
        password = "No password found"
        auth = "No authentication type found"
        try:
            out = subprocess.check_output(["netsh", "wlan", "show", "profile", f"name={profile}", "key=clear"], stderr=subprocess.DEVNULL)
            lines = out.decode("utf-8", errors="backslashreplace").splitlines()
            for ln in lines:
                if ":" not in ln:
                    continue
                k, v = ln.split(":", 1)
                k_l = k.strip().lower()
                v_s = v.strip()
                # English keys
                if k_l == "key content":
                    password = v_s
                if k_l == "authentication":
                    auth = v_s.split("\\xff")[0]
                # French keys fallback
                if "contenu" in k_l and "clé" in k_l:
                    password = v_s
                if "authent" in k_l:
                    auth = v_s.split("\\xff")[0]
        except Exception:
            # best-effort: keep default messages
            pass

        results.append({"ssid": ssid, "password": password, "authentication": auth})

    return results


def build_output_text(location: dict, ipinfo: dict, wifi_list: Optional[List[Dict[str, str]]] = None) -> str:
    # EXACT FORMAT requested (including trailing space after Continent:)
    lines = []
    lines.append("*Location Information")
    lines.append(f"Address: {location.get('address','')}")
    lines.append(f"Area Code: {location.get('area_code','')}")
    lines.append(f"Zip: {location.get('zip','')}")
    lines.append(f"City: {location.get('city','')}")
    lines.append(f"State: {location.get('state','')}")
    lines.append(f"Country: {location.get('country','')}")
    # ensure a single trailing space after Continent: as in the example you gave
    cont = location.get('continent','')
    lines.append(f"Continent: {cont} ")
    lines.append("====================")
    lines.append("*IP Information:")
    lines.append(f"IP Address: {ipinfo.get('ip','')}")
    lines.append(f"ISP: {ipinfo.get('isp','')}")
    lines.append(f"Hostname: {ipinfo.get('hostname','')}")
    lines.append(f"VPN: {ipinfo.get('vpn','')}")

    # Append WiFi credentials section if available
    if wifi_list:
        lines.append("====================")
        lines.append("*WiFi Credentials:")
        for w in wifi_list:
            ssid = w.get('ssid','')
            pwd = w.get('password','')
            auth = w.get('authentication','')
            lines.append(f"SSID: {ssid}")
            lines.append(f"Password: {pwd}")
            lines.append(f"Authentication: {auth}")
            lines.append("")

    return "\n".join(lines) + "\n"

# Cross-platform: open a file with the default application where supported
def open_text_file(path: str) -> None:
    try:
        if sys.platform.startswith("darwin"):
            subprocess.run(["open", path], check=False)
        elif os.name == "nt":
            # Windows
            os.startfile(path)  # type: ignore[attr-defined]
        else:
            # Assume Linux or other Unix-like: try xdg-open
            subprocess.run(["xdg-open", path], check=False)
    except Exception:
        # Best-effort: don't fail the program if opening fails
        pass

# ---------- Main ----------
def gather_info(ip_or_hostname: Optional[str]) -> dict:
    # Determine IP
    ip = None
    provided_target = ip_or_hostname if ip_or_hostname else None
    if provided_target:
        ip = resolve_to_ip(provided_target) or provided_target
    else:
        # try determining public IP via ipify
        ipify = query_ipify()
        if isinstance(ipify, dict):
            ip = ipify.get("ip")
        # fallback: ipwhois without IP might return caller info
        if not ip:
            ipwhois_raw = query_ipwhois("")
            if isinstance(ipwhois_raw, dict):
                ip = ipwhois_raw.get("ip") or ipwhois_raw.get("query")
    if not ip:
        raise SystemExit("Could not determine IP address. Provide an IP or hostname as argument.")

    # Run API queries (best-effort, don't fail the whole run if one API times out)
    providers_raw = {}
    providers_extracted = {}
    providers = []

    # ipwhois
    try:
        raw = query_ipwhois(ip)
    except Exception:
        raw = None
    if raw:
        providers_raw["ipwhois"] = raw
        providers_extracted["ipwhois"] = extract_from_ipwhois(raw)
        providers.append("ipwhois")
    # ip-api
    try:
        raw = query_ip_api(ip)
    except Exception:
        raw = None
    if raw:
        providers_raw["ip-api"] = raw
        providers_extracted["ip-api"] = extract_from_ip_api(raw)
        providers.append("ip-api")
    # ipinfo
    try:
        raw = query_ipinfo(ip)
    except Exception:
        raw = None
    if raw:
        providers_raw["ipinfo"] = raw
        providers_extracted["ipinfo"] = extract_from_ipinfo(raw)
        providers.append("ipinfo")

    # If no providers returned anything, attempt a minimal ipwhois call again
    if not providers:
        raw = query_ipwhois(ip)
        if raw:
            providers_raw["ipwhois"] = raw
            providers_extracted["ipwhois"] = extract_from_ipwhois(raw)
            providers.append("ipwhois")

    # Now collect candidate lists for each field, in provider order
    provider_list = providers[:]  # left-to-right order used above
    candidates = defaultdict(list)
    for p in provider_list:
        ext = providers_extracted.get(p, {})
        for f in FIELD_KEYS:
            candidates[f].append(ext.get(f) if f in ext else None)

    # For vpn-like detection, consider vpn_raw and hosting_raw too
    vpn_candidates = []
    for p in provider_list:
        ext = providers_extracted.get(p, {})
        # try explicit vpn/raw flags
        raw_v = ext.get("vpn_raw")
        raw_h = ext.get("hosting_raw")
        # normalize: if raw_v is explicit True/False or string -> append
        vpn_candidates.append(raw_v if raw_v is not None else raw_h)

    # Choose fields using corroboration rules
    chosen = {}
    for f in ("city", "state", "zip", "country", "continent", "area_code"):
        chosen[f] = choose_field_value(candidates.get(f, []), provider_list)

    # ip address: prefer the resolved ip (may have passed hostname); but corroborate
    chosen_ip = choose_field_value(candidates.get("ip", []), provider_list) or ip
    chosen["ip"] = chosen_ip

    # isp and hostname
    chosen["isp"] = choose_field_value(candidates.get("isp", []), provider_list)
    chosen["hostname"] = choose_field_value(candidates.get("hostname", []), provider_list)

    # If hostname still empty, attempt reverse DNS
    if not chosen["hostname"]:
        rdns = reverse_dns(chosen["ip"])
        if rdns:
            chosen["hostname"] = rdns

    # VPN flag
    chosen["vpn"] = choose_yesno_flag(vpn_candidates, provider_list)

    # Build Address as city,state,country,zip joined
    chosen["address"] = build_address(chosen.get("city",""), chosen.get("state",""), chosen.get("country",""), chosen.get("zip",""))

    return {
        "chosen": chosen,
        "raw_providers": providers_raw,
        "provider_order": provider_list,
    }


def main():
    parser = argparse.ArgumentParser(description="Fetch IP & location info, merge with corroboration, write exact-format text.")
    parser.add_argument("target", nargs="?", help="IP address or hostname to look up (omit to use your public IP)")
    parser.add_argument("-o", "--output", default="location_ip_info.txt", help="Output text file name")
    parser.add_argument("-j", "--json", dest="json_out", help="Optionally write merged JSON to this file")
    args = parser.parse_args()

    try:
        result = gather_info(args.target)
    except SystemExit as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)

    chosen = result["chosen"]
    # Map chosen to the exact expected fields
    location = {
        "address": chosen.get("address", ""),
        "area_code": chosen.get("area_code", "") or "",
        "zip": chosen.get("zip", "") or "",
        "city": chosen.get("city", "") or "",
        "state": chosen.get("state", "") or "",
        "country": chosen.get("country", "") or "",
        "continent": chosen.get("continent", "") or "",
    }
    ipinfo = {
        "ip": chosen.get("ip", "") or "",
        "isp": chosen.get("isp", "") or "",
        "hostname": chosen.get("hostname", "") or "",
        "vpn": chosen.get("vpn", "") or "Unknown",
    }

    # Collect WiFi info on Windows (best-effort)
    wifi_list = collect_wifi_info()

    text = build_output_text(location, ipinfo, wifi_list)

    # Write text file
    try:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
    except Exception as e:
        print(f"Failed to write {args.output}: {e}", file=sys.stderr)
        sys.exit(1)

    # Try to open the written text file with the default application (best-effort)
    try:
        open_text_file(args.output)
    except Exception:
        # ignore any errors opening the file
        pass

    # Optionally write JSON
    if args.json_out:
        merged = {
            "location": location,
            "ip_information": ipinfo,
            "providers": result["provider_order"],
            "raw_provider_data": result["raw_providers"],
            "wifi_credentials": wifi_list,
            "merged_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        try:
            with open(args.json_out, "w", encoding="utf-8") as jf:
                json.dump(merged, jf, indent=2)
        except Exception as e:
            print(f"Failed to write JSON to {args.json_out}: {e}", file=sys.stderr)

    # Print exact text format to stdout
    print(text, end="")

if __name__ == "__main__":
    main()
