# DB-IP Country Lite

IP geolocation data by [DB-IP](https://db-ip.com), licensed under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/). The bundled November 2026 CSV archive is unmodified. The 732,796 ranges cover IPv4 and IPv6 and provide country or region codes.

- [Original November 2026 download](https://download.db-ip.com/free/dbip-country-lite-2026-11.csv.gz)
- [DB-IP Country Lite downloads and attribution terms](https://db-ip.com/db/lite.php)
- SHA-256 `e5c8459d638a272ece7f4d7cfa49dce18d91b4f403f6940ba9249bf0db3781fd`

To update the snapshot, download the desired month's CSV gzip from DB-IP, replace the bundled file, update `Version` and the embed directive in `ipregion.go`, record the source and checksum here, and run `go test ./internal/ipregion`.
