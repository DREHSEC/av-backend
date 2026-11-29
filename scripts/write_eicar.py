#!/usr/bin/env python3
"""Write tests/eicar.txt: the standard, harmless EICAR antivirus test file.

It is not stored in git because endpoint antivirus quarantines it on clone/checkout.
The string is split here so this source file does not trip scanners either.
"""
from pathlib import Path

EICAR = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
         b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")

target = Path(__file__).resolve().parent.parent / "tests" / "eicar.txt"
target.write_bytes(EICAR)
print(f"wrote {target.relative_to(target.parent.parent)} ({len(EICAR)} bytes)")
