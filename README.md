<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">ASN.1 BER/DER Decoding & Security-Payload Shredding in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-asn1/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-asn1/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-asn1/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-asn1?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/asn1/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-asn1</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker that decodes generic **ASN.1** **BER / CER / DER**
blobs into DuckDB JSON / `STRUCT` / `LIST` / table rows, with an **OID → name
registry** and first-class structural decoders for the security/telecom payloads
that ride on ASN.1: **SNMP** PDUs, **Kerberos** tickets, **LDAP** wire messages,
**CMS / PKCS#7**, **PKCS#8 / PKCS#12**, and **OCSP**. Pure in-engine scalar/table
compute over a `BLOB` column — no network, no state, **no crypto verification**
(structural decode only). It is the structural-decode sibling to `vgi-x509`
(certs + TLS) and `vgi-cbor` (CBOR/COSE).

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/asn1/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'asn1' AS asn1 (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-asn1'
);

-- Decode a DER `SEQUENCE { INTEGER 5 }` into its nested typed JSON
-- projection.
SELECT asn1.main.decode(from_hex('3003020105'));

-- Project the same blob into self-describing JSON, one object per TLV node.
SELECT asn1.main.to_json(from_hex('3003020105'));

-- Render an `openssl asn1parse`-style indented text dump of the blob.
SELECT asn1.main.dump(from_hex('3003020105'));
```

## Documentation

- **[Orchard: ASN.1 BER/DER Decoding & Security-Payload Shredding](https://query.farm/products/orchard/connectors/asn1/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/asn1/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
