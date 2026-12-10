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
{W}   ╚════██║██╔══██║██║╚██╔╝██║██╔══██║██║   ██║██╔══██╗██╔══██║
{M}   ███████║██║  ██║██║ ╚═╝ ██║██║  ██║╚██████╔╝██║  ██║██║  ██║
{M}   ╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝
         {Y}» {W}MP GOVT SUBSCRIBER INTEL & OSINT TOOL {Y}«
         {R}Status: {G}Deep Scan {W}| {R}Dev: {G}chx
    """)


def log(tag, msg, color=W):
    tags = {"info": f"{C}[*]{S}", "ok": f"{G}[+]{S}", "err": f"{R}[-]{S}",
            "sec": f"{M}[#]{S}", "warn": f"{Y}[!]{S}"}
    print(f"{tags.get(tag, '[*]')} {color}{msg}{S}")


def draw_box(title, data):
    width = 65
    print(f"\n{C}┌── {W}{title} {C}{'─' * (width - len(title) - 5)}┐{S}")
    for key, val in data.items():
        if val and str(val).strip() not in ("None", "", "0", "N/A"):
            v = str(val)
            if len(v) > 39:
                v = v[:36] + "..."
            print(f"{C}│ {G}{key:<18}{W}: {Y}{v:<39} {C}│{S}")
    print(f"{C}└{'─' * (width - 2)}┘{S}")


# ---------------- crypto ----------------

def _aes_key(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


def decrypt_data(b64_wire: str, secret: str) -> str:
    """AES-256-GCM: wire = base64(IV(12) || ciphertext || tag(16))"""
    blob = base64.b64decode(b64_wire)
    iv, body = blob[:12], blob[12:]
    ct, tag = body[:-16], body[-16:]
    cipher = AES.new(_aes_key(secret), AES.MODE_GCM, nonce=iv, mac_len=16)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


# ---------------- client ----------------

class SamagraIntel:
    def __init__(self):
        self.base = "https://samagra.gov.in/Services/"
        self.version_url = self.base + "CommonWebApi.svc/GetAppVersion"
        self.details_url = self.base + "CommonWebApi.svc/GetDetailsBySamagra"
        self.headers = {
            "User-Agent": "okhttp/4.12.0",
            "Content-Type": "application/json; charset=UTF-8",
            "Authorization": "Basic c2FtYWdyYUFwaTpzYW1hZ3JhQDEyMw==",
        }
        self.ettpe = None
        self._load_keys()

    def _load_keys(self):
        try:
            with open(CACHE_FILE) as f:
                d = json.load(f)
            if time.time() - d.get
            
