#!/usr/bin/env python3
import sys, os
sys.path.insert(0, os.path.dirname(__file__))
from app import app, init_db

if __name__ == '__main__':
    init_db()
    print("="*52)
    print("  🛡️ SecureVault - Enterprise Document Security")
    print("="*52)
    print("  URL:  http://localhost:5000")
    print("  Demo: demo@securevault.io / demo123")
    print("  Encryption: AES-256-GCM")
    print("  Timezone: IST (UTC+5:30)")
    print("="*52)
    app.run(debug=False, host='0.0.0.0', port=5000)
