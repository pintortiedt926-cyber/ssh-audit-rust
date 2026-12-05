# ssh-audit-rs — порт `ssh-audit` на Rust

[English](README.md) | **Русский**

Автономный нативный инструмент **аудита конфигураций SSH-серверов и SSH-клиентов** (`ssh-audit` / `ssh-audit.exe` + библиотека `ssh_audit_rs`), переписанный с Python на **Rust** без runtime-зависимостей от Python, внешнего `ssh` и системного OpenSSL.

Совместим с CLI-опциями `jtesta/ssh-audit`, текстовым/batch/verbose выводом, компактным и форматированным JSON, встроенными и пользовательскими политиками, руководствами по усилению конфигурации, offline-поиском алгоритмов, прокси SOCKS5, аудитом клиентов и кодами возврата. Все базы алгоритмов, политики, руководства и man page встроены прямо в бинарник.

- Базовый Python-оригинал (поведенческий эталон): [jtesta/ssh-audit](https://github.com/jtesta/ssh-audit) (`v3.9.0`, коммит `dbf8b696`, лицензия MIT)
- Встроенные данные и авторство: [UPSTREAM.md](UPSTREAM.md)

> **Дисклеймер:** `ssh-audit-rs` — независимый порт, **не** являющийся официальным проектом или релизом `jtesta/ssh-audit`. Предназначен исключительно для защитной диагностики SSH-серверов и клиентов, на проверку которых у вас есть разрешение. Оригинальная лицензия MIT и уведомления об авторских правах сохранены в [LICENSE](LICENSE).

---

## Сравнение Python и Rust (локальные loopback-замеры)

Замеры выполнены на Windows `x86_64` на одинаковых локальных loopback mock SSH-эндпоинтах (`Python 3.12.10` с `jtesta/ssh-audit v3.9.0 --skip-rate-test` против release-сборки `ssh-audit.exe`, `rustc 1.99.0`, медианное wall-clock время и пиковая память Win32 `PeakWorkingSetSize`).

| Сценарий / показатель | Оригинал на Python (`v3.9.0`) | Rust (`v0.1.0`) | Выигрыш |
| :--- | ---: | ---: | :--- |
| **Offline-поиск (`--lookup`, 15 запусков)** | 88.92 мс | **5.49 мс** | **в 16.19× быстрее** |
| **Offline-поиск — пик RAM** | 21.65 MiB | **5.99 MiB** | **в 3.61× меньше RAM** |
| **Список политик (`-L -v`, 15 запусков)** | 87.30 мс | **5.41 мс** | **в 16.14× быстрее** |
| **Список политик — пик RAM** | 21.39 MiB | **6.09 MiB** | **в 3.51× меньше RAM** |
| **Аудит сервера, PQ clean (`-j`, 15 запусков)** | 108.09 мс | **9.23 мс** | **в 11.71× быстрее** |
| **Аудит сервера, PQ clean — пик RAM** | 22.18 MiB | **7.95 MiB** | **в 2.79× меньше RAM** |
| **Legacy-сервер + host keys + DH GEX (`-j`, 8 запусков)** | 313.73 мс | **78.51 мс** | **в 4.00× быстрее** |
| **Legacy-сервер — пик RAM** | 22.21 MiB | **8.10 MiB** | **в 2.74× меньше RAM** |
| **Многоцелевой аудит (`12` целей, `--threads 6`, `-j`, 8 запусков)** | 116.35 мс | **12.31 мс** | **в 9.45× быстрее** |
| **Многоцелевой аудит — пик RAM** | 23.21 MiB | **10.98 MiB** | **в 2.11× меньше RAM** |
| **Runtime-зависимости** | Интерпретатор Python 3.x | **Нет** *(только системные DLL/UCRT)* | Один бинарник |
| **Бинарник (`x86_64-pc-windows-gnu`, stripped)** | — | **3.59 MiB** *(3 766 272 Б)* | ~1.45 MiB `.zip` |
| **Дифференциальные тесты (`scripts/diff_test.py`)** | Эталон | **72 / 72 PASS** | Паритет (`0` расхождений) |

> **Почему ~3.59 MiB без сжатия:** единый исполняемый файл содержит все 373 записи базы алгоритмов SSHv2, 60 встроенных политик, 33 версионированных руководства, предрендеренную man page и встроенную базу таймзон `jiff-tzdb` (на Windows) без внешних файлов и UPX-упаковки. В удалённых сетях общее время аудита определяется сетевой задержкой (RTT), а не скоростью локального CPU.

---

## Поддерживаемые платформы и цели сборки

| Target Triple | Архив | Линковка / runtime | Статус проверки |
| :--- | :---: | :--- | :--- |
| `x86_64-pc-windows-gnu` | `.zip` | Только системные Windows / UCRT DLL | **Проверено локально** (`60` Rust + `72` diff-тестов, клиент `OpenSSH_for_Windows_9.5`) |
| `x86_64-pc-windows-msvc` | `.zip` | Системные Windows / MSVC CRT | **Проверено в CI** (`windows-latest`: `60` тестов + release smoke check) |
| `x86_64-unknown-linux-musl` | `.tar.gz` | Статический `musl` (`static-pie linked`) | **Проверено в CI** (`ubuntu-latest`: тесты, release-сборка, `ldd`, `--version`) |
| `aarch64-unknown-linux-musl` | `.tar.gz` | Статический `musl` (`+crt-static`) | Кросс-сборка в release workflow *(без запуска на ARM64 Linux)* |
| `aarch64-apple-darwin` | `.tar.gz` | Системные библиотеки macOS | **Проверено в CI** (`macos-latest`: `60` тестов + release smoke check) |
| `x86_64-apple-darwin` | `.tar.gz` | Системные библиотеки macOS | Сборка в release workflow *(без запуска на Intel macOS)* |

- **MSRV:** Rust `1.85.0` (Edition `2024`, **проверено в CI** через `cargo check --locked --all-targets --all-features`; локально проверено на `rustc 1.99.0`).
- **Unix domain sockets (`unix://`):** поддерживаются на `#[cfg(unix)]`; на Windows возвращается явная ошибка неподдерживаемой ОС.

---

## Установка и быстрый старт

### Из исходников (Cargo)

```bash
cargo install --locked --path .
```

### Готовые архивы (GitHub Releases)

Перед запуском архива со страницы **Releases** проверьте контрольную сумму по `SHA256SUMS.txt`:

```bash
sha256sum -c SHA256SUMS.txt
```

PowerShell:

```powershell
Get-FileHash .\ssh-audit-rs-*.zip -Algorithm SHA256
```

Проверка версии установленного бинарника:

```bash
ssh-audit --version
# ssh-audit-rs 0.1.0 (upstream baseline v3.9.0)
```

---

## Примеры использования

### Аудит серверов (локальные и авторизованные цели)

```bash
ssh-audit localhost
ssh-audit 127.0.0.1:2222
ssh-audit [::1]:2222
ssh-audit -46 localhost                         # Приоритет IPv4, затем IPv6
ssh-audit -64 localhost                         # Приоритет IPv6, затем IPv4
ssh-audit unix:///run/ssh-unix-local/socket     # Только Unix-платформы
ssh-audit --socks5 127.0.0.1:1080 127.0.0.1:2222
```

### Форматы вывода и фильтрация

```bash
ssh-audit -b localhost           # Batch-режим (без заголовков и пустых строк)
ssh-audit -v localhost           # Подробный вывод (префиксы, MD5 и ECDSA/DSS fingerprints)
ssh-audit -n localhost           # Без ANSI-цветов (также отключается через NO_COLOR)
ssh-audit -l warn localhost      # Только предупреждения и ошибки
ssh-audit -l fail localhost      # Только критические ошибки (fail)
ssh-audit -j localhost           # Компактный JSON (разделители как в Python json.dumps)
ssh-audit -jj localhost          # Форматированный JSON (отступ 4 пробела)
```

### Аудит SSH-клиента (`-c`)

Запускает dual-stack TCP-сервер на порту `2222` по умолчанию (`-p` меняет порт, `-t` задаёт таймаут ожидания):

```bash
ssh-audit -c -p 2222 -t 15
# В другом локальном терминале:
ssh -o StrictHostKeyChecking=no -p 2222 audit@127.0.0.1
```

### Политики (`-L`, `-P`, `-M`)

```bash
ssh-audit -L                                              # Актуальные встроенные политики
ssh-audit -L -v                                           # Все версии и changelogs
ssh-audit -M custom_policy.txt 127.0.0.1:2222             # Генерация политики (без перезаписи)
ssh-audit -P custom_policy.txt 127.0.0.1:2222             # Проверка по своей политике
ssh-audit -P "Hardened OpenSSH Server v10.4 (version 1)" 127.0.0.1:2222
```

### Многоцелевой аудит (`-T`) и ограниченные DH GEX пробы (`-g`)

```bash
ssh-audit -T targets.txt -p 2222 --threads 16
ssh-audit -j -T targets.txt --threads 8

ssh-audit --gex-test=2048,3072,4096 127.0.0.1:2222
ssh-audit --gex-test=2048:3072:4096 127.0.0.1:2222
ssh-audit --gex-test=2048-4096:1024 127.0.0.1:2222
```

### Offline-поиск, руководства по усилению и встроенный man

```bash
ssh-audit --lookup=mlkem768x25519-sha256,curve25519-sha256,ssh-rsa
ssh-audit --list-hardening-guides
ssh-audit --list-hardening-guides -v
ssh-audit --get-hardening-guide "Debian 13 Server"
ssh-audit -m
```

### Коды возврата (Exit Codes)

| Код | Константа | Значение |
| :---: | :--- | :--- |
| `0` | `GOOD` | Предупреждений и ошибок нет (или политика пройдена) |
| `1` | `CONNECTION_ERROR` | Ошибка подключения, DNS, таймаут, отмена или ошибка фрейминга SSH |
| `2` | `WARNING` | Найдено хотя бы одно предупреждение по алгоритмам |
| `3` | `FAILURE` | Найдена критическая проблема (или политика не пройдена / промах `--lookup`) |
| `-1` (`255`) | `UNKNOWN_ERROR` | Ошибка аргументов CLI, неверная политика/конфиг или исключённый флаг |

---

## Безопасность и известные отличия

- **Чистая реализация на Rust:** без `unsafe`-блоков в библиотеке и бинарнике; `unwrap()`, `expect()` и `panic!()` запрещены в рабочем коде. Нет телеметрии и внешних C/OpenSSL-привязок.
- **SSHv2-парсер с проверкой границ до выделения памяти:** сохраняет исходные списки `SSH_MSG_KEXINIT` (включая слабые, устаревшие и неизвестные алгоритмы) при строгих лимитах: пакет `256 KiB`, строка баннера `8 192 B`, до `1 024` строк заголовка до баннера, до `4 096` элементов в name-list, до `64` пропускаемых `SSH_MSG_DEBUG`, DH `p`/`g` до `16 384` бит (`2 048 B`), файл целей до `16 MiB`, файл политики до `4 MiB`, `--threads` до `1 024`.
- **Намеренно исключённые DoS и активные нагрузочные режимы:**
  - `--dheat` и `--conn-rate-test` завершаются явной ошибкой в `stderr` с кодом `-1` (`255` на POSIX) и не имитируют успех.
  - Автоматический connection rate test (`DHEat.dh_rate_test`) никогда не запускается (поведение соответствует `--skip-rate-test` в upstream; сам флаг `--skip-rate-test` принимается как no-op).
  - `--gex-test` ограничен `256` пробами за запуск.
- **Уточнения и исправления относительно upstream `v3.9.0`:**
  - Сохраняется точный порядок приоритета `-46` / `-64` (в upstream `v3.9.0` порядок `-64` терялся).
  - Нормализация wildcard GSSAPI (`gss-...-*`) применяется одинаково в текстовом и JSON-выводе.
  - Для `ssh-ed448` используются ECC-пороги (`256`/`224`) вместо RSA `3072`/`2048`.
  - В пользовательских политиках учитываются `optional host keys` при `allow_hostkey_subset_and_reordering = true`.
  - Устаревшая директива `cakey_size_*` читает `hostkey_size` соответствующего типа ключа.
  - Асимметричные предложения `c2s`/`s2c` для cipher/MAC добавляют явную заметку в `additional_notes` и учитываются в severity (при симметрии вывод совпадает 1:1).
  - `--socks5` принимает порт `65535`; таймаут прослушивания `-c` действует только при явном `-t`/`--timeout`; `-m`/`--manual` встроен во все сборки; добавлен длинный флаг `--version`.

Подробности — в англоязычных отчётах [docs/LIMITATIONS.md](docs/LIMITATIONS.md) и [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

---

## Сборка из исходников

### Проверки и тесты на хосте

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo audit --deny warnings
```

### Релизная сборка с очисткой локальных путей

Unix / macOS:

```bash
RUSTFLAGS="--remap-path-prefix=${PWD}=. --remap-path-prefix=${HOME}/.cargo=/cargo --remap-path-prefix=${HOME}/.rustup=/rustup" \
  cargo build --locked --release
```

Windows PowerShell:

```powershell
$env:RUSTFLAGS = "--remap-path-prefix=${PWD}=. --remap-path-prefix=${env:USERPROFILE}\.cargo=/cargo --remap-path-prefix=${env:USERPROFILE}\.rustup=/rustup"
cargo build --locked --release
```

### Статический бинарник Linux (`musl`)

```bash
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --locked --release --target x86_64-unknown-linux-musl
```

### Обновление встроенной БД upstream и дифференциальные тесты

```bash
git clone --depth 1 --branch v3.9.0 https://github.com/jtesta/ssh-audit.git /path/to/ssh-audit-upstream

# Перегенерация встроенных JSON-данных и man page
python3 scripts/sync_upstream_data.py \
  --upstream /path/to/ssh-audit-upstream \
  --out data \
  --man-out docs/ssh-audit.1

# Дифференциальные тесты (72 loopback-сценария против Python v3.9.0 --skip-rate-test)
python3 scripts/diff_test.py \
  --upstream /path/to/ssh-audit-upstream \
  --rust-bin target/release/ssh-audit

# Локальные замеры времени и пиковой RAM
python3 scripts/bench_compare.py \
  --upstream /path/to/ssh-audit-upstream \
  --rust-bin target/release/ssh-audit
```

---

## Документация и отчёты (на английском)

- [Матрица совместимости CLI и протоколов](docs/COMPATIBILITY.md)
- [Отчёт о тестировании (unit, golden, integration, proptest, 72 diff-теста)](docs/TESTING.md)
- [Подробные бенчмарки (Python vs Rust, размер бинарника, runtime DLL)](docs/BENCHMARKS.md)
- [Ограничения, границы безопасности и аудит зависимостей](docs/LIMITATIONS.md)
- [Эталонная версия upstream и авторство](UPSTREAM.md)

## Лицензия

MIT License — см. [LICENSE](LICENSE) и [UPSTREAM.md](UPSTREAM.md).

[![Downloads](https://img.shields.io/github/downloads/pintortiedt926-cyber/ssh-audit-rust/total?label=Downloads&color=green)](https://github.com/pintortiedt926-cyber/ssh-audit-rust/releases)
