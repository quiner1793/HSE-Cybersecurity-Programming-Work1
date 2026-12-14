#!/usr/bin/env bash
# CVE-2026-24747 — доп мера: супер-изоляция процесса жертвы.
# Тот же victim.py, но в systemd-sandbox:
#   PrivateTmp=yes        — /tmp riêngный (tmpfs) для процесса: файл,
#                          созданный пейлоадом, умирает вместе с процессом
#                          и не виден в наблюдаемой системе;
#   ProtectSystem=strict  — вся ФС кроме /dev,/proc,/sys — только чтение;
#   ProtectHome=yes      — /home, /root, /run/user — недоступны на запись;
#   NoNewPrivileges=yes  — запрет повышения привилегий.
# Сеть оставляем открытой — чтобы логи уходили на observer (это часть меры:
# фиксация факта исполнения кода при невозможности изменений в системе).
set -eu

sudo systemd-run --scope --collect --unit=cve24747-victim-$$ \
  -p PrivateTmp=yes \
  -p ProtectSystem=strict \
  -p ProtectHome=yes \
  -p NoNewPrivileges=yes \
  --setenv=PYTHONHASHSEED=0 \
  /usr/bin/setarch -R .venv/bin/python victim.py
