#!/usr/bin/env python3
"""
Automatische verificatie voor 'TamperedAttachment' (OpenPGP detached signatures).
Gebruikt een tijdelijke GNUPGHOME zodat je eigen GPG-keyring schoon blijft.
"""

import glob
import os
import re
import subprocess
import tempfile


def solve():
    with tempfile.TemporaryDirectory() as gnupghome:
        env = os.environ.copy()
        env["GNUPGHOME"] = gnupghome

        # 1. Importeer de publieke sleutel van de ondertekenaar
        subprocess.run(
            ["gpg", "--batch", "--import", "archivist.asc"],
            env=env,
            check=True,
            capture_output=True,
        )

        # 2. Verifieer elke detached signature
        files = ["message.txt"] + sorted(glob.glob("attachments/part*.txt"))
        valid_parts = {}

        for filepath in files:
            sigpath = filepath + ".sig"
            res = subprocess.run(
                ["gpg", "--batch", "--status-fd", "1", "--verify", sigpath, filepath],
                env=env,
                capture_output=True,
                text=True,
            )
            is_good = "GOODSIG" in res.stdout
            status = "GOOD" if is_good else "BAD"
            print(f"[{status}] {filepath}")

            if is_good and filepath.startswith("attachments/"):
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()
                m = re.search(r"FLAG_PART(\d+)=(.+)", content)
                if m:
                    valid_parts[int(m.group(1))] = m.group(2).strip()

        # 3. Voeg geldige delen samen op numerieke volgorde
        flag = "".join(valid_parts[k] for k in sorted(valid_parts))
        print(f"\n[+] Samengestelde flag: {flag}")


if __name__ == "__main__":
    solve()
