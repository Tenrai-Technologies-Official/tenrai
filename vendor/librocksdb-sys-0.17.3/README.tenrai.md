# librocksdb-sys 0.17.3 / RocksDB 10.4.2

Source: the published librocksdb-sys 0.17.3+10.4.2 crate.
Archive SHA-256: `cef2a00ee60fe526157c9023edab23943fae1ce2ab6f4abb2a807c1746835de9`.

The Windows filename adapter converts RocksDB-added forward slashes to backslashes before calling native file APIs. This keeps extended-length paths usable for database, snapshot and spool files. `windows-long-paths.patch` records the local changes.
