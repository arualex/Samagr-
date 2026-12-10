from flask import Flask, jsonify, request
import os
import base64
import hashlib
import urllib3
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

PHOTO_DIR = "samagra_intel_photos"
CACHE_FILE = "samagra_keys.json"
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
        self.ettpe = None  # यहाँ अपनी key/token लोड करने का लॉजिक जोड़ें
        self.headers = {
            "User-Agent": "okhttp/4.12.0",
            "Content-Type": "application/json; charset=UTF-8",
            "Authorization": "Basic <पूरा_base64_टोकन_यहाँ_डालें>",
        }

    def get_full_intel(self, uid: str):
        # यहाँ UID के आधार पर डेटा लाने का कोड लिखें
        raise NotImplementedError("get_full_intel अभी लागू नहीं किया गया है")

    def get_user_ids(self, mobile: str):
        # यहाँ मोबाइल नंबर के आधार पर UID लाने का कोड लिखें
        raise NotImplementedError("get_user_ids अभी लागू नहीं किया गया है")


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

    try:
        if uid:
            data = tool.get_full_intel(uid)
            return jsonify({"status": "success", "uid": uid, "data": data})

        if mobile:
            uids = tool.get_user_ids(mobile)
            return jsonify({"status": "success", "mobile": mobile, "uids": uids})

        return jsonify({"status": "error", "message": "Provide ?mobile= or ?uid="}), 400
    except NotImplementedError as e:
        return jsonify({"status": "error", "message": str(e)}), 501
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


if __name__ == "__main__":
    os.makedirs(PHOTO_DIR, exist_ok=True)
    app.run(debug=True)
    
