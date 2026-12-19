# Agentic SRE Alert Triage & Postmortem Copilot

[![CI](https://github.com/nazaa-arch/agentic-sre-postmortem-copilot/actions/workflows/ci.yml/badge.svg)](https://github.com/nazaa-arch/agentic-sre-postmortem-copilot/actions/workflows/ci.yml) ![Update](https://img.shields.io/badge/label-update%20%7C%202026--12--19-2ea44f) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Python MCP Server + Next.js/TypeScript copilot untuk melakukan triase log/metrik insiden produksi secara otomatis dan menyusun draf *blameless postmortem* dengan gerbang persetujuan manusia (*Human-in-the-Loop*).

## Tujuan

Menjembatani sinyal alert produksi (log error & metrik latensi/error rate) ke server **Model Context Protocol (MCP)** sehingga agen SRE dapat mengelompokkan akar masalah tanpa mengeksekusi tindakan atau menerbitkan postmortem tanpa persetujuan manusia.

## Fitur Utama

- **Log Fingerprinting & Clustering**: Mengelompokkan ratusan log error berdasarkan pola pesan yang dinormalisasi (`<hex>`, `<n>`).
- **Metric Anomaly Detector**: Deteksi lonjakan metrik berbasis Z-score terhadap baseline historis.
- **Zero-Dependency MCP Server (`stdio`)**: Menyediakan tool `triage_alerts`, `draft_postmortem`, dan `approve_postmortem`.
- **HITL Approval State Machine**: Draf selalu berstatus `PENDING_REVIEW` hingga disetujui atau ditolak oleh reviewer manusia.
- **Next.js / TypeScript Dashboard (`src/app/`)**: Pratinjau klaster alert dan panel approval interaktif.

## Instalasi

```bash
git clone https://github.com/nazaa-arch/agentic-sre-postmortem-copilot.git
cd agentic-sre-postmortem-copilot
python --version  # Python 3.10+
```

Untuk UI Next.js (opsional):
```bash
npm install
npm run dev
```

## Contoh Penggunaan

```bash
# 1. Jalankan triase dari bundel log & metrik JSON
python -m sre_copilot.cli triage incident_bundle.json

# 2. Jalankan server MCP stdio untuk Claude / Cursor / Antigravity
python -m sre_copilot.cli mcp
```

## Pengujian

```bash
python -m unittest discover -s tests -v
```

## Lisensi

[MIT](LICENSE)
