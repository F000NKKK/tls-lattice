<div align="center">

<a id="top"></a>

# 🔐 TLS Lattice

### Явные контракты защищённых потоков и криптографические бэкенды

[![CI](https://github.com/F000NKKK/tls-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/tls-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](Cargo.toml)

🇺🇸 [English](README.md) | 🇷🇺 **Русский**

[Архитектура](ARCHITECTURE.md) • [Исходники](crates/) • [Разработка](#-разработка)

</div>

---

## 📖 Обзор

Общие контракты TLS-сессий, отдельный бэкенд Rustls и фасад. Асинхронный I/O
через Async Lattice 0.5.0, на той же опубликованной основе, что и Transport Lattice. TLS 1.2/1.3, проверка сертификатов по конфигурации,
ALPN и закрытие с close_notify для последовательных сессий. Поддерживаются
также независимые половины с явным драйвером. DTLS и интеграция конвейерного
DNS остаются в планах.

Бэкенд Rustls реализует `DuplexTlsSession`: один владелец TLS-состояния,
независимое чтение и запись транспорта, ограниченные буферы. Драйвер
запускается явно. Отмена операции или уничтожение половины завершает
соединение; отдельное штатное закрытие duplex-сессии пока не реализовано.

## 🛠️ Разработка

```sh
cargo check --workspace
cargo test --workspace
```

Матрица поддерживаемых фич описана в архитектуре и CI репозитория.
