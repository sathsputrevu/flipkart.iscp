#!/usr/bin/env python3
"""
detector_full_candidate_name.py

Usage:
    python3 detector_full_candidate_name.py <input_csv_path>

Reads a CSV with columns: record_id, Data_json
Outputs: redacted_output_candidate_full_name.csv with columns: record_id, redacted_data_json, is_pii
"""

import sys, re, json, csv, os
from typing import Dict, Any, Tuple

# --------- Regexes ---------
RE_10_DIGIT_PHONE = re.compile(r"(?<!\d)(?:\+91[-\s]?)?(?:0[-\s]?)?(\d{10})(?!\d)")
RE_12_DIGIT_AADHAR = re.compile(r"(?<!\d)(\d{4})[\s-]?(\d{4})[\s-]?(\d{4})(?!\d)")
RE_IN_PASSPORT = re.compile(r"\b([A-Z][0-9]{7})\b")
RE_UPI = re.compile(r"\b([a-zA-Z0-9._\-]{2,})@([a-zA-Z]{2,})\b")
RE_EMAIL = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[A-Za-z]{2,}\b")
RE_IPv4 = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
RE_PINCODE = re.compile(r"(?<!\d)(\d{6})(?!\d)")

def mask_phone(s: str) -> str:
    # Keep first 2 and last 2 digits
    return s[:2] + "XXXXXX" + s[-2:]

def mask_aadhar(match: re.Match) -> str:
    # Redact fully while keeping spacing format
    parts = match.groups()
    sep1 = " " if match.group(0).find("-") == -1 else "-"
    return "XXXX XXXX XXXX"

def mask_passport(p: str) -> str:
    if len(p) >= 3:
        return p[0] + "XXXXX" + p[-1]
    return "[REDACTED_PII]"

def mask_upi(local: str, domain: str) -> str:
    if len(local) <= 2:
        return local[0] + "X@" + domain if local else "X@" + domain
    return local[:2] + ("X" * max(3, len(local)-2)) + "@" + domain

def mask_email(e: str) -> str:
    try:
        local, domain = e.split("@", 1)
    except ValueError:
        return "[REDACTED_PII]"
    if len(local) <= 2:
        masked_local = local[0] + "X" if local else "X"
    else:
        masked_local = local[:2] + ("X" * (len(local) - 2))
    return masked_local + "@" + domain

def mask_name(name: str) -> str:
    tokens = name.split()
    masked = []
    for t in tokens[:2]:  # first + last primarily
        if not t:
            continue
        if len(t) == 1:
            masked.append(t + "XXX")
        else:
            masked.append(t[0] + "XXX" * ((len(t)-1 + 2)//3))
    return " ".join(masked)

def mask_ip(ip: str) -> str:
    try:
        parts = ip.split(".")
        if len(parts) == 4:
            parts[-1] = "XXX"
            return ".".join(parts)
    except Exception:
        pass
    return "[REDACTED_PII]"

def is_full_name_present(d: Dict[str, Any]) -> Tuple[bool, str]:
    # Full name via 'name' with two tokens OR first_name+last_name
    if isinstance(d.get("name"), str):
        tokens = d["name"].strip().split()
        if len(tokens) >= 2:
            return True, d["name"]
    if d.get("first_name") and d.get("last_name"):
        return True, f"{d.get('first_name')} {d.get('last_name')}"
    return False, ""

def email_present(d: Dict[str, Any]) -> Tuple[bool, str]:
    for k in ("email", "username"):
        v = d.get(k)
        if isinstance(v, str) and RE_EMAIL.search(v):
            return True, RE_EMAIL.search(v).group(0)
    return False, ""

def address_present(d: Dict[str, Any]) -> bool:
    addr = d.get("address")
    city = d.get("city")
    pin = d.get("pin_code")
    # Address considered meaningful if fairly long or city+pin present
    if isinstance(addr, str) and len(addr.strip()) >= 10:
        return True
    if isinstance(city, str) and city.strip() and (isinstance(pin, str) or isinstance(pin, int)):
        if RE_PINCODE.search(str(pin)):
            return True
    return False

def device_or_ip_present(d: Dict[str, Any]) -> Tuple[bool, str, str]:
    if d.get("device_id"):
        return True, str(d.get("device_id")), "device"
    ip = d.get("ip_address")
    if isinstance(ip, str) and RE_IPv4.search(ip):
        return True, RE_IPv4.search(ip).group(0), "ip"
    return False, "", ""

def redact_value_by_key(k: str, v: Any) -> Any:
    if v is None:
        return v
    s = str(v)
    if k in ("phone", "contact"):
        m = RE_10_DIGIT_PHONE.search(s)
        if m:
            return s.replace(m.group(1), mask_phone(m.group(1)))
    if k == "aadhar":
        m = RE_12_DIGIT_AADHAR.search(s)
        if m:
            return "XXXX XXXX XXXX"
    if k == "passport":
        m = RE_IN_PASSPORT.search(s)
        if m:
            return s.replace(m.group(1), mask_passport(m.group(1)))
    if k == "upi_id":
        m = RE_UPI.search(s)
        if m:
            return s.replace(m.group(0), mask_upi(m.group(1), m.group(2)))
    if k == "email":
        m = RE_EMAIL.search(s)
        if m:
            return s.replace(m.group(0), mask_email(m.group(0)))
    if k in ("name",):
        return mask_name(s)
    if k in ("ip_address",):
        m = RE_IPv4.search(s)
        if m:
            return s.replace(m.group(1), mask_ip(m.group(1)))
    if k in ("address",):
        return "[REDACTED_PII]"
    if k in ("device_id",):
        return "[REDACTED_PII]"
    # Also scan generic strings for standalone identifiers
    # (defensive; avoid touching non-PII keys where regexes might appear randomly)
    return s

def detect_standalone(d: Dict[str, Any]) -> bool:
    # standalone if any of the below found
    for key in ("phone", "contact"):
        v = d.get(key)
        if isinstance(v, (str,int)):
            if RE_10_DIGIT_PHONE.search(str(v)):
                return True
    for key in ("aadhar",):
        v = d.get(key)
        if isinstance(v, (str,int)) and RE_12_DIGIT_AADHAR.search(str(v)):
            return True
    v = d.get("passport")
    if isinstance(v, str) and RE_IN_PASSPORT.search(v):
        return True
    v = d.get("upi_id")
    if isinstance(v, str) and RE_UPI.search(v):
        return True
    return False

def apply_redactions(d: Dict[str, Any], redact_keys):
    out = {}
    for k, v in d.items():
        if k in redact_keys:
            out[k] = redact_value_by_key(k, v)
        else:
            out[k] = v
    return out

def main():
    if len(sys.argv) < 2:
        print("Usage: python3 detector_full_candidate_name.py <input_csv_path>")
        sys.exit(1)
    in_path = sys.argv[1]
    out_path = os.path.join(os.path.dirname(in_path) or ".", "redacted_output_candidate_full_name.csv")

    with open(in_path, newline='', encoding="utf-8") as f_in, open(out_path, "w", newline='', encoding="utf-8") as f_out:
        reader = csv.DictReader(f_in)
        fieldnames = ["record_id", "redacted_data_json", "is_pii"]
        writer = csv.DictWriter(f_out, fieldnames=fieldnames)
        writer.writeheader()

        for row in reader:
            record_id = row.get("record_id")
            data_json_raw = row.get("Data_json") or row.get("data_json") or "{}"
            try:
                d = json.loads(data_json_raw)
            except Exception:
                # Try to fix common double-quote escaping issues
                try:
                    fixed = data_json_raw.replace("''", '"').replace("'", '"')
                    d = json.loads(fixed)
                except Exception:
                    d = {}

            # Detect standalone
            is_standalone = detect_standalone(d)

            # Detect combinatorial
            full_name_present, full_name_val = is_full_name_present(d)
            email_has, email_val = email_present(d)
            addr_present = address_present(d)
            device_present, device_val, device_type = device_or_ip_present(d)

            combo_count = sum([1 if full_name_present else 0,
                               1 if email_has else 0,
                               1 if addr_present else 0,
                               1 if device_present else 0])

            is_combo = combo_count >= 2
            is_pii = bool(is_standalone or is_combo)

            # Determine which keys to redact
            redact_keys = set()
            if is_standalone:
                for k in ("phone", "contact", "aadhar", "passport", "upi_id"):
                    if d.get(k):
                        redact_keys.add(k)
            if is_combo:
                if full_name_present:
                    # redact name / first/last
                    if d.get("name"):
                        redact_keys.add("name")
                    if d.get("first_name"):
                        redact_keys.add("first_name")
                    if d.get("last_name"):
                        redact_keys.add("last_name")
                if email_has and d.get("email"):
                    redact_keys.add("email")
                if addr_present:
                    for k in ("address", "city", "pin_code", "state"):
                        if d.get(k) is not None:
                            redact_keys.add(k) if k=="address" else None
                if device_present:
                    if device_type == "device" and d.get("device_id"):
                        redact_keys.add("device_id")
                    if device_type == "ip" and d.get("ip_address"):
                        redact_keys.add("ip_address")

            # Redact
            redacted = apply_redactions(d, redact_keys)
            redacted_json_str = json.dumps(redacted, ensure_ascii=False)

            writer.writerow({
                "record_id": record_id,
                "redacted_data_json": redacted_json_str,
                "is_pii": str(bool(is_pii))
            })

    print(f"Wrote output to: {out_path}")

if __name__ == "__main__":
    main()
