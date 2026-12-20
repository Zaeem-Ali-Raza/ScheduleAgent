import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import asyncio
import httpx
from app.main import app

async def run_checks():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        print("Testing /health...")
        r1 = await client.get("/health")
        print("Health status:", r1.status_code, r1.json())
        assert r1.status_code == 200

        print("Testing / (Landing)...")
        r2 = await client.get("/")
        print("Landing status:", r2.status_code, "HTML Length:", len(r2.text))
        assert r2.status_code == 200
        assert "Email-to-Calendar Assistant" in r2.text

        print("Testing /auth/demo-login...")
        r3 = await client.get("/auth/demo-login", follow_redirects=False)
        print("Demo login status:", r3.status_code, "Location:", r3.headers.get("location"))
        assert r3.status_code == 303
        assert r3.headers.get("location") == "/dashboard"

    print("[SUCCESS] All Phase 1 ASGI endpoints verified directly!")

if __name__ == "__main__":
    asyncio.run(run_checks())
