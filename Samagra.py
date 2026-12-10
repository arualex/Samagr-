from flask import Flask, jsonify, request
import requests
import json
import os
import base64
import hashlib
import time
import threading
import urllib3
from typing import Any
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

PHOTO_DIR = os.environ.get("PHOTO_DIR", "/tmp/samagra_intel_photos")
CACHE_FILE = os.environ.get("CACHE_FILE", "/tmp/samagra_keys.json")
KEY_TTL = 6 * 3600


def _aes_key(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


def decrypt_data(b64_wire: str, secret: str) -> str:
    """AES-256-GCM: wire = base64(IV(12) || ciphertext || tag(16))"""
    blob = base64.b64decode(b64_wire)
    iv, body = blob[:12], blob[12:]
    ct, tag = body[:-16], body[-16:]
    cipher = AES.new(_aes_key(secret), AES.MODE_GCM, nonce=iv, mac_len=16)
    return cipher.decrypt_and_verify(ct, tag).decode("utf-8")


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
        self._lock = threading.Lock()
        self.ettpe = None
        self.last_error = None
        self._load_keys()

    def _load_keys(self):
        with self._lock:
            try:
                with open(CACHE_FILE, "r", encoding="utf-8") as f:
                    d = json.load(f)
                if time.time() - d.get("ts", 0) < KEY_TTL and d.get("ettpe"):
                    self.ettpe = d.get("ettpe")
                    return
            except Exception:
                pass
        self.fetch_keys()

    def fetch_keys(self, force: bool = False):
        with self._lock:
            if self.ettpe and not force:
                return
            try:
                r = requests.post(
                    self.version_url,
                    headers=self.headers,
                    json={},
                    timeout=30,
                    verify=False,
                )
                print("VERSION STATUS:", r.status_code, flush=True)
                print("VERSION BODY:", r.text[:400], flush=True)
                text = r.content.decode("utf-8-sig", errors="ignore").strip()
                j = json.loads(text)
                if j.get("status") != "Success":
                    self.last_error = f"status={j.get('status')}, msg={j.get('message')}"
                    return
                rows = j.get("data") or []
                if not rows:
                    self.last_error = "empty data rows"
                    return
                row = rows[0]
                self.ettpe = row.get("E1")
                if not self.ettpe:
                    self.last_error = f"E1 missing in row keys: {list(row.keys())}"
                    return
                self.last_error = None
                os.makedirs(os.path.dirname(CACHE_FILE) or ".", exist_ok=True)
                with open(CACHE_FILE, "w", encoding="utf-8") as f:
                    json.dump(
                        {
                            "ettpe": self.ettpe,
                            "tttpe": row.get("T1"),
                            "rpre": row.get("R1"),
                            "rpost": row.get("R2"),
                            "ts": time.time(),
                        },
                        f,
                    )
            except Exception as e:
                self.last_error = repr(e)
                print("FETCH KEYS ERROR:", repr(e), flush=True)

    def _post_decrypt(self, url: str, payload: dict, label: str = ""):
        try:
            r = requests.post(
                url,
                headers=self.headers,
                json=payload,
                timeout=30,
                verify=False,
            )
            if r.status_code != 200:
                print(f"[{label}] HTTP {r.status_code}", flush=True)
                return None
            text = r.content.decode("utf-8-sig", errors="ignore").strip()
            j = json.loads(text)
        except Exception as e:
            print(f"[{label}] net/parse error: {repr(e)}", flush=True)
            return None

        status = j.get("status")
        code = j.get("code")
        if status != "Success" or code != 200:
            print(f"[{label}] status={status} code={code} msg={j.get('message')}", flush=True)
            return None

        data = j.get("data")
        if isinstance(data, str) and len(data) > 30:
            if not self.ettpe:
                self.fetch_keys(force=True)
            if not self.ettpe:
                return None
            try:
                pt = decrypt_data(data, self.ettpe)
            except Exception as e:
                print(f"[{label}] decrypt error: {repr(e)}", flush=True)
                return None
            try:
                return json.loads(pt)
            except Exception:
                return {"_raw": pt}

        return data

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

    def get_user_ids(self, mobile: str):
        res = self._post_decrypt(
            self.details_url,
            {"samagraID": "0", "MobileNo": mobile},
            "lookup",
        )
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

    def get_full_intel(self, uid: str):
        res = self._post_decrypt(self.details_url, {"samagraID": str(uid)}, f"uid:{uid}")
        if not res:
            return None

        summary = {
            "full_name": self._smart_get(res, ["MemberNameE", "Name", "FirstName", "FullName"]),
            "hindi_name": self._smart_get(res, ["MemberNameH", "NameHi", "NameHindi"]),
            "relation": self._smart_get(res, ["Relation"]),
            "father_name": self._smart_get(res, ["FatherName", "RFatherName"]),
            "mother_name": self._smart_get(res, ["MotherName", "RMotherName"]),
            "dob": self._smart_get(res, ["Dob", "DOB", "DateOfBirth"]),
            "gender": self._smart_get(res, ["Gender", "GenderName"]),
            "family_id": self._smart_get(res, ["FamilyID", "FamilyId", "familyID"]),
            "mobile": self._smart_get(res, ["MobileNo", "Mobile", "ContactNo"]),
            "address": self._smart_get(res, ["Address", "Address1", "FullAddress"]),
            "district": self._smart_get(res, ["District", "DistrictName"]),
            "category": self._smart_get(res, ["CategoryName", "Category"]),
        }

        photo_b64 = self._smart_get(res, ["Photo", "MemberPhoto", "ProfilePhoto"])
        photo_path = None
        if photo_b64:
            photo_path = self.save_photo(photo_b64, uid, summary["full_name"] or "Unknown")

        return {
            "summary": summary,
            "photo_saved": photo_path,
            "raw": res,
        }

    def save_photo(self, b64: str, uid: str, name: str):
        try:
            if not b64 or len(b64) < 100:
                return None
            if "," in b64:
                b64 = b64.split(",")[1]
            b64 += "=" * (-len(b64) % 4)
            img_data = base64.b64decode(b64)
            safe = "".join(x for x in name if x.isalnum()) or "unknown"
            os.makedirs(PHOTO_DIR, exist_ok=True)
            path = os.path.join(PHOTO_DIR, f"{uid}_{safe}.jpg")
            with open(path, "wb") as f:
                f.write(img_data)
            return path
        except Exception:
            return None


client = SamagraIntel()


@app.route("/")
def home():
    return jsonify({"status": "success", "message": "Samagra API Running"})


@app.route("/lookup")
def lookup():
    mobile = request.args.get("mobile", "").strip()
    uid = request.args.get("uid", "").strip()

    if not client.ettpe:
        client.fetch_keys(force=True)
    if not client.ettpe:
        return jsonify({
            "status": "error",
            "message": "Ettpe key not available",
            "debug": client.last_error,
        }), 500

    if uid:
        data = client.get_full_intel(uid)
        return jsonify({"status": "success", "uid": uid, "data": data})

    if mobile:
        uids = client.get_user_ids(mobile)
        return jsonify({"status": "success", "mobile": mobile, "uids": uids})

    return jsonify({"status": "error", "message": "Provide ?mobile= or ?uid="}), 400


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
