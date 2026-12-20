import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

print("1. Importing app.main...")
from app.main import app
print("2. app.main imported successfully!")
