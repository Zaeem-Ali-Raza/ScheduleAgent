"""
VAPID Key Generator for Web Push Notifications.
Generates an ECDSA P-256 key pair, saves private key as PEM or base64,
and outputs public key in uncompressed point base64url format for browsers.
"""
import os
import base64
from pathlib import Path
from py_vapid import Vapid
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ENV_PATH = Path(".env")

def generate_and_update_env():
    v = Vapid()
    v.generate_keys()
    
    # 65-byte uncompressed point -> base64url (no padding) for browser PushManager
    pub_bytes = v.public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    b64_pub = base64.urlsafe_b64encode(pub_bytes).rstrip(b'=').decode('ascii')
    
    # Raw private key in base64url or private PEM
    private_pem = v.private_pem().decode('utf-8').strip()
    
    # Write or update .env
    content = ""
    if ENV_PATH.exists():
        content = ENV_PATH.read_text(encoding="utf-8")
        
    lines = [line for line in content.splitlines() if not line.startswith("VAPID_")]
    
    # Also save a private key file vapid_private.pem to avoid multi-line env issues
    pem_path = Path("vapid_private.pem")
    pem_path.write_text(private_pem, encoding="utf-8")
    
    lines.append(f"VAPID_PUBLIC_KEY={b64_pub}")
    lines.append(f"VAPID_PRIVATE_KEY_PATH={pem_path.resolve()}")
    lines.append("VAPID_CLAIMS_EMAIL=admin@example.com")
    
    ENV_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] Generated VAPID Keys!")
    print(f"     Public Key: {b64_pub[:15]}...{b64_pub[-10:]}")
    print(f"     Private Key saved to: {pem_path}")

if __name__ == "__main__":
    generate_and_update_env()
