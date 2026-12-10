from flask import Flask, jsonify, request
import requests, json, os, base64, sys, hashlib, time
import urllib3
from typing import Any
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)


@app.route("/")
def home():
    return jsonify({"status": "success", "message": "Samagra API Running"})


@app.route("/lookup")
def lookup():
    mobile = request.args.get("mobile", "").strip()
    uid = request.args.get("uid", "").strip()

    tool = SamagraIntel()
    if not tool.ettpe:
        return jsonify({"status": "error", "message": "Ettpe key not available"}), 500

    if uid:
        data = tool.get_full_intel(uid)
        return jsonify({"status": "success", "uid": uid, "data": data})

    if mobile:
        uids = tool.get_user_ids(mobile)
        return jsonify({"status": "success", "mobile": mobile, "uids": uids})

    return jsonify({"status": "error", "message": "Provide ?mobile= or ?uid="}), 400


# language: Python 3, file: samagra.py
# pip install pycryptodome requests urllib3 colorama

G, R, Y, C, M, W, S = "\033[1;32m", "\033[1;31m", "\033[1;33m", "\033[1;36m", "\033[1;35m", "\033[1;37m", "\033[0m"

PHOTO_DIR = "samagra_intel_photos"
CACHE_FILE = "samagra_keys.json"
KEY_TTL = 6 * 3600

if not os.path.exists(PHOTO_DIR):
    os.makedirs(PHOTO_DIR)


def banner():
    os.system('cls' if os.name == 'nt' else 'clear')
    print(f"""
{C}   ███████╗ █████╗ ███╗   ███╗ █████╗  ██████╗ ██████╗  █████╗ 
{C}   ██╔════╝██╔══██╗████╗ ████║██╔══██╗██╔════╝ ██╔══██╗██╔══██╗
{W}   ███████╗███████║██╔████╔██║███████║██║  ███╗██████╔╝███████║
{W}   ╚════██║██╔══██║██║╚██╔
: {path}", G)

        if not name:
            log("warn", "Structure unknown — dumping raw payload:", Y)
            print(f"{W}{json.dumps(res, indent=2, ensure_ascii=False)[:1500]}{S}")

        return res

    def save_photo(self, b64, uid, name):
        try:
            if not b64 or len(b64) < 100:
                return None
            if "," in b64:
                b64 = b64.split(",")[1]
            b64 += '=' * (-len(b64) % 4)
            img_data = base64.b64decode(b64)
            safe = ''.join(x for x in name if x.isalnum()) or "unknown"
            path = os.path.join(PHOTO_DIR, f"{uid}_{safe}.jpg")
            with open(path, "wb") as f:
                f.write(img_data)
            return path
        except Exception:
            return None


# ---------------- main ----------------

def main():
    banner()
    tool = SamagraIntel()
    if not tool.ettpe:
        log("err", "Ettpe key not available — aborting")
        return

    target = input(f"{W}[?] Enter Target Mobile: {G}").strip()
    if not target:
        return

    uids = tool.get_user_ids(target)
    if not uids:
        log("err", "No records found.")
        return

    log("ok", f"Found {len(uids)} linked member(s): {', '.join(uids)}")
    for uid in uids:
        tool.get_full_intel(uid)

    print(f"\n{M}[!] SCAN COMPLETE [!]{S}\n")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{R}[!] Stopped.{S}")
