# Offline GeoIP database

The enrichment service uses a MaxMind GeoLite2-City.mmdb file at
`/app/geoip/GeoLite2-City.mmdb` as the **final-fallback geolocation
provider** (`enrichment/enrichment/apis/maxmind.py`).

It runs FIRST in the enrichment chain so any online provider that
returns truthy country/lat/lon values overwrites it - meaning when
VirusTotal, IPInfo, or Shodan all fail or return empty, the IP still
ends up on the attack map.

## Why the file isn't checked in

It is ~60 MB of binary data that changes monthly. It is gitignored.

## Where it comes from

The mmdb is extracted from the official Logstash image, which bundles
it via the `logstash-filter-geoip` plugin. No MaxMind account needed.

## Refreshing

```bash
# From the repo root
./scripts/fetch_geoip.sh
make rebuild SERVICE=enrichment
```

The script prefers a running `mirage-logstash` container; if none is
running it spins up a throwaway container from the logstash image.

## Verifying the file is loaded

After rebuilding the enrichment image, check the container log:

```
docker logs mirage-enrichment 2>&1 | grep -i maxmind
# → MaxMind GeoLite2 database loaded from /app/geoip/GeoLite2-City.mmdb
```

If the file is missing, the maxmind module degrades to a no-op and
prints a warning instead of failing the build - online providers
continue working as before.
