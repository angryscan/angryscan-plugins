# Angry Data Scanner Plugins

Official pluggable modules and signed module registry for Angry Data Scanner (ADS), implementing `Plugin ABI v1` (`WIT` Component Model `ads:plugin@1.0.0` and native `ADS_ABI_V1`).

## Layout

- `plugins/engines/` — Optional detection engines (`Vectorscan`, `PCRE2`, `ONNX NER`).
- `plugins/extractors/` — Format extractors (`PDFium`, BSD-2 `libarchive` RAR).
- `plugins/connectors/` — Data source connectors (SQL including external `.sqlite` targets, Cloud/S3, NoSQL, Hive).
- `plugins/exporters/` — Analytical exporters (`Apache Parquet` Stage B projection).
- `registry/` — Signed module registry metadata (`Ed25519` + `SHA-256`).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
