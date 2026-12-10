from flask import Flask, jsonify, request

app = Flask(__name__)
@app.route("/")
def home():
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
    
    return jsonify({"status": "success", "message": "Samagra API Running"})

if __name__ == "__main__":
    app.run()
# language: Python 3, file: samagra.py
# pip install pycryptodome requests urllib3 colorama

import requests, json, os, base64, sys, hashlib, time
import urllib3
from typing import Any
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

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
            if time.time() - d.get("ts", 0) < KEY_TTL:
                self.ettpe = d.get("ettpe")
                return
        except Exception:
            pass
        self.fetch_keys()

    def fetch_keys(self, force=False):
        if self.ettpe and not force:
            return
        try:
            r = requests.post(self.version_url, headers=self.headers, json={},
                              timeout=20, verify=False)
            text = r.content.decode("utf-8-sig", errors="ignore").strip()
            j = json.loads(text)
            if j.get("status") != "Success":
                log("err", f"version fetch: {j.get('message')}")
                return
            rows = j.get("data") or []
            if not rows:
                log("err", "no version rows")
                return
            row = rows[0]
            self.ettpe = row.get("E1")
            with open(CACHE_FILE, "w") as f:
                json.dump({"ettpe": self.ettpe, "tttpe": row.get("T1"),
                           "rpre": row.get("R1"), "rpost": row.get("R2"),
                           "ts": time.time()}, f)
            log("info", f"Ettpe loaded: {Y}{self.ettpe}{S}", C)
        except Exception as e:
            log("err", f"key fetch: {e}")

    def _post_decrypt(self, url, payload, label=""):
        """POST -> decode UTF-8-sig -> unwrap -> decrypt base64 data field"""
        try:
            r = requests.post(url, headers=self.headers, json=payload,
                              timeout=25, verify=False)
            if r.status_code != 200:
                log("err", f"[{label}] HTTP {r.status_code}")
                return None
            text = r.content.decode("utf-8-sig", errors="ignore").strip()
            j = json.loads(text)
        except Exception as e:
            log("err", f"[{label}] net/parse: {e}")
            return None

        status = j.get("status")
        code = j.get("code")
        msg = j.get("message") or ""

        if status != "Success" or code != 200:
            log("warn", f"[{label}] {status} {code} {msg}")
            return None

        data = j.get("data")
        if isinstance(data, str) and len(data) > 30:
            # encrypted
            if not self.ettpe:
                log("err", f"[{label}] Ettpe missing")
                return None
            try:
                pt = decrypt_data(data, self.ettpe)
            except Exception as e:
                log("err", f"[{label}] decrypt: {e}")
                return None
            try:
                return json.loads(pt)
            except Exception:
                return {"_raw": pt}

        # already plain (some legacy endpoints)
        return data

    # -------- deep finder --------

    def _smart_get(self, obj: Any, keys: list):
        if isinstance(obj, dict):
            for k, v in obj.items():
                if k in keys:
                    return v
            for v in obj.values():
                res = self._smart_get(v, keys)
                if res is not None:
                    return res
        elif isinstance(obj, list):
            for item in obj:
                res = self._smart_get(item, keys)
                if res is not None:
                    return res
        return None

    # -------- public methods --------

    def get_user_ids(self, mobile):
        log("info", f"Hunting Member IDs for: {Y}{mobile}{S}", C)
        res = self._post_decrypt(self.details_url,
                                 {"samagraID": "0", "MobileNo": mobile},
                                 "lookup")
        if not res:
            return []
        items = res if isinstance(res, list) else res.get("data", res)
        if isinstance(items, dict):
            items = [items]
        if not isinstance(items, list):
            items = [res]

        ids = []
        for it in items:
            uid = self._smart_get(it, ["UserID", "samagraID", "MemberID", "FamilyMemberID"])
            if uid:
                ids.append(str(uid))
        return list(dict.fromkeys(ids))

    def get_full_intel(self, uid):
        log("sec", f"Deep-Diving into UID: {Y}{uid}{S}", M)
        res = self._post_decrypt(self.details_url, {"samagraID": str(uid)}, f"uid:{uid}")
        if not res:
            log("err", f"No response for {uid}")
            return None

        name = self._smart_get(res, ["MemberNameE", "Name", "FirstName", "FullName"])
        name_hi = self._smart_get(res, ["MemberNameH", "NameHi", "NameHindi"])
        dob = self._smart_get(res, ["Dob", "DOB", "DateOfBirth"])
        gender = self._smart_get(res, ["Gender", "GenderName"])
        f_id = self._smart_get(res, ["FamilyID", "FamilyId", "familyID"])
        mob = self._smart_get(res, ["MobileNo", "Mobile", "ContactNo"])
        addr = self._smart_get(res, ["Address", "Address1", "FullAddress"])
        dist = self._smart_get(res, ["District", "DistrictName"])
        cat = self._smart_get(res, ["CategoryName", "Category"])
        relation = self._smart_get(res, ["Relation"])
        father = self._smart_get(res, ["FatherName", "RFatherName"])
        mother = self._smart_get(res, ["MotherName", "RMotherName"])
        aadhaar = self._smart_get(res, ["AdhaarID", "AadhaarID"])
        photo_b64 = self._smart_get(res, ["Photo", "MemberPhoto", "ProfilePhoto"])

        intel = {
            "Full Name": name or "Unknown",
            "Hindi Name": name_hi or "N/A",
            "Relation": relation or "N/A",
            "Father Name": father or "N/A",
            "Mother Name": mother or "N/A",
            "DOB": dob or "N/A",
            "Gender": gender or "N/A",
            "Family ID": f_id or "N/A",
            "Mobile": mob or "N/A",
            "Aadhaar": aadhaar or "N/A",
            "Address": addr or "N/A",
            "District": dist or "N/A",
            "Category": cat or "N/A",
        }
        draw_box(f"INTEL: {uid}", intel)

        if photo_b64:
            path = self.save_photo(photo_b64, uid, name or "Unknown")
            if path:
                log("ok", f"Photo saved: {path}", G)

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
