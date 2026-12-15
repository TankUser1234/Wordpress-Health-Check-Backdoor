# health-check 1.7.1 — `disable-plugin-hash` PoC

Reproduction for a Low-severity finding in the WordPress plugin
**Health Check & Troubleshooting** (`health-check`), version **1.7.1**.

> The plugin gates its Troubleshooting Mode behind a secret stored in the
> `health-check-disable-plugin-hash` option. A must-use plugin loads before every
> other plugin and, whenever a request carries a matching
> `?health-check-disable-plugin-hash=` value, **disables all active plugins except
> those the request names** — with no authentication, capability, or login check on
> that value. The secret is `md5( rand() )` (≤ 2³¹, a non-cryptographic PRNG),
> compared non-constant-time with `!==`, and never expires.

Impact: an attacker's requests can silently switch off security plugins (two-factor,
login limiters, plugin-level WAFs). Combined with a known/guessed password this
reduces a 2FA-protected login to password-only for the attacker's session.
Estimated **CVSS 3.1 ≈ 3.7 (Low)**. CWE-330 / CWE-338 (weak PRNG) + CWE-613
(insufficient expiration).

## Layout

| File | Purpose |
|------|---------|
| `docker-compose.yml` | The lab: WordPress 6.x + MariaDB + WP-CLI. Plugins installed from wordpress.org; no third-party code bundled. |
| `setup.sh` | Bootstraps the lab, deploys the health-check MU plugin, and stores a `health-check-disable-plugin-hash` exactly as the plugin generates it (`md5(rand())`). |
| `throughput_probe.py` | Measures sustained request rate against the gate — evidence that it applies no rate limit, lockout, or auth. |
| `poc_online_bruteforce.py` | Online candidate-enumeration test using the `Expires`-header response difference; sharded (`--shards`/`--shard`) and resumable (`--start`). Illustrates the missing control; see scope note below. |
| `evidence/online-bruteforce-access.log` | Target-side Apache log: 500,077 gate requests accepted unthrottled in ~9.5 min (~882 req/s). |

## Requirements

- Docker Desktop (running)
- Python 3.8+ (standard library only)

## Quick start

```bash
docker compose up -d
bash setup.sh                 # prints the generated health-check-disable-plugin-hash

# show the gate has no rate limit / lockout (sends wrong guesses, reports req/s):
python3 throughput_probe.py 5 20

# online candidate-enumeration test (see --help for sharding/resume options):
python3 poc_online_bruteforce.py --host localhost:8080 --threads 32
```

Tear down: `docker compose down -v`

## Scope / honesty

- The online test is included to **document a missing control, not to claim a fast
  remote takeover.** It shows the gate accepts guesses from unauthenticated requests with
  no rate limit, lockout, or auth — the captured log has 500,077 guesses accepted
  unthrottled (~882 req/s to the gate via HEAD; the full login-POST path is slower,
  ~190 req/s).
- Even at the faster rate, covering the 2³¹ keyspace averages ~14 days on one host
  (~1.4 days split across 10). That slowness is **incidental** to WordPress's per-request
  bootstrap cost, not an engineered defense.
- Because the keyspace is only 2³¹ (`md5(rand())`, a non-cryptographic PRNG), the realistic
  path to the secret is an offline entropy attack or the secret's non-HttpOnly/non-Secure
  cookie — not blind online guessing. This repo demonstrates only the missing-control and
  throughput aspects.

## Authorized use

This is defensive security research, intended for disclosure to the plugin
maintainers. Run it **only** against the local lab it builds, or against systems you
are explicitly authorized to test. Do not use it against third-party sites.

## Disclosure

Health Check & Troubleshooting is maintained by the WordPress.org team. Report via
[Wordfence Bug Bounty](https://www.wordfence.com/threat-intel/vulnerabilities/submit),
[HackerOne / WordPress](https://hackerone.com/wordpress), or the plugin's security
contacts on wordpress.org.

## Affected

- **Plugin:** Health Check & Troubleshooting — **1.7.1**
  (https://wordpress.org/plugins/health-check/, https://github.com/WordPress/health-check)
- **Sink:** `health-check/mu-plugin/health-check-troubleshooting-mode.php` lines 435–490.
- **Secret generation:** `HealthCheck/class-health-check-loopback.php:162,272,323`,
  `HealthCheck/class-health-check-troubleshoot.php:36`.
