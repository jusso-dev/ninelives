# Architecture

NineLives is one program with a database, and a few helpers around it. Everything except the disposable browsers runs on one server with Docker Compose.

<ScreenshotFigure
  src="/diagrams/architecture.svg"
  alt="Analysts reach NineLives through Caddy, and the disposable browsers directly on the server of Kasm. NineLives opens links itself, and asks threat intelligence through Cyberbro and Squid. Sentinel, Defender, Teams and the identity provider are outside."
  title="What talks to what"
  caption="The two grey areas are your servers. Everything else is outside."
/>

## The parts

| Part | What it does | Who reaches it |
| :--- | :--- | :--- |
| **Caddy** | Takes HTTPS connections and passes them on | Your analysts, Sentinel's playbooks and Prometheus |
| **NineLives** | The console, the API and all checks. It keeps cases and the audit ledger in one SQLite file. | Only Caddy |
| **Cyberbro** | Asks threat intelligence services. It has no sign-in of its own. | Only NineLives |
| **Squid** | The way out for Cyberbro. It refuses private addresses and logs every request. | Cyberbro, and chambers of the older Neko backend |
| **Kasm** | Runs the disposable browsers, on a server of its own | NineLives over its API, and your analysts for the screen of a browser |

## Three things that people get wrong

**NineLives opens links itself.** These requests go out directly, or through [your own proxy](/getting-started/operations#behind-an-outbound-proxy), and not through Squid. Before each request, also after a redirect, NineLives looks the name up and refuses private addresses.

**Analysts talk to Kasm directly.** NineLives decides who gets the link to a session. After that, Kasm checks the link, and Caddy and NineLives do not see the connection any more.

**Nothing in this stack limits what a Kasm session can reach.** The browser runs on the server of Kasm and reaches whatever that server reaches. [Close your network to it](/getting-started/operations#what-a-browser-session-can-reach) with a firewall.

## The networks

Each container only joins the networks that it needs. The names begin with `ninelives_`.

| Network | Subnet | Who is in it | Way to the internet |
| :--- | :--- | :--- | :--- |
| `frontend_net` | `10.219.1.0/28` | Caddy, NineLives | Yes |
| `internal_net` | `10.219.2.0/28` | NineLives, Cyberbro | No |
| `cti_egress_net` | `10.219.4.0/28` | Cyberbro, Squid | Yes. Cyberbro is set to use Squid. |
| `kasm_net` | `10.219.6.0/28` | NineLives, Kasm | Yes. Only with `docker-compose.kasm.yml`, for a trial on one server. |
| `detonation_net` | `10.219.3.0/26` | Caddy, Squid, Neko chambers | Yes. Only used by the older backend. |
| `docker_api_net` | `10.219.5.0/28` | NineLives, the proxy in front of Docker | No. Only used by the older backend. |

`docker-compose.homelab.yml` differs: Cyberbro asks the services directly, Caddy speaks HTTP behind Tailscale, and NineLives calls Kasm without TLS inside a Docker network.

## Behind a gateway or load balancer

When an Azure Application Gateway, Front Door or a load balancer stands in front of Caddy, every request comes from its address. The ledger would name it for everybody, and the limit on requests without a sign-in would count all people together. Name its network in `.env`:

```bash
TRUSTED_PROXY=10.0.4.0/24
```

Caddy and NineLives then believe what this proxy says in `X-Forwarded-For`, and nobody else. Look at your own address in **Audit ledger** afterwards. The proxy must reach Caddy on port 443, and nothing else should.

## Neko chambers

The older backend starts browsers with Docker on the server of NineLives. It is only used when `KASM_ENABLED=false`.

- **Whoever takes over NineLives can take over the server.** It has to create containers, which is as good as root. A proxy in front of Docker refuses everything else, such as running commands in other containers. Kasm does not need this.
- Caddy asks NineLives about each request to a chamber (`forward_auth`) and refuses every request arriving from `detonation_net` (`{$DETONATION_NET_CIDR:10.219.3.0/26}`) with `403`, so a compromised chamber container cannot reach the console, its static assets, SAML endpoints, `/healthz`, or `/api/*` through Caddy. `docker-compose.yml` gives `frontend_net` higher gateway priority (`gw_priority: 100` vs `0`, requiring Docker Engine 28.0+ / Docker Compose 2.33.1+) so published host traffic always enters via `frontend_net`.
- A chamber is set to use Squid and cannot look up names itself (`Dns: ["127.0.0.1"]`). A program in it can still ignore proxy settings and open raw IP connections unless the host firewall rules below are in place.
- **Automatic start-up firewall check & fail-closed launch guard:** Whenever `KASM_ENABLED=false` and `NEKO_DRY_RUN_MODE=false`, NineLives runs a short-lived, read-only, capability-dropped probe container on `ninelives_detonation_net` at start-up (and in parallel whenever an administrator clicks **Check Connections** in **System**). The probe inspects the real kernel bridge interface name (`com.docker.network.bridge.name` if configured, otherwise `br-<id>`), tests host input filtering across the detonation gateway and up to four other host Docker bridge gateways on ports `443`, `80`, `22`, and `1`, and verifies direct TCP and UDP (`1.1.1.1:53`, `8.8.8.8:53`) egress filtering against `169.254.169.254:80` plus at least one reference target that NineLives first confirms is reachable from the host itself (`NEKO_FIREWALL_PROBE_TARGET`, `OUTBOUND_PROXY_URL`, or `1.1.1.1:443`/`8.8.8.8:443`). Hosts protected with `iptables` (`DROP` or default ICMP `REJECT`), `ufw`, `firewalld`, or native `nftables` (`drop` or ICMP `reject`) all pass cleanly (avoid `--reject-with tcp-reset`, which looks identical to an unfirewalled closed port). On air-gapped or perimeter-firewalled hosts where `1.1.1.1:443` and `8.8.8.8:443` are blocked upstream and no `OUTBOUND_PROXY_URL` is configured, set `NEKO_FIREWALL_PROBE_TARGET` (default empty) to an internal `ip:port` reachable from the host (such as your corporate DNS server, router, or proxy) so NineLives can prove chambers cannot reach your internal network — otherwise NineLives fails closed rather than silently passing an unprotected host. If either rule is missing — or if the probe cannot run because Docker is unreachable, no gateway is reported, no reference target is reachable from the host, or no Neko image is pulled yet — NineLives logs a warning, surfaces it in **System → Settings to correct**, **System → Connections** (`Neko chamber firewall`), `/metrics` (`ninelives_connection_failing`), and as a warning banner in **Detonation chambers** for `DetonationOperator` and `PlatformAdmin` (via `nekoFirewallWarning` on `/api/v1/auth/status` and `/api/v1/rbac/me`), and **refuses to launch Neko chambers** (`POST /api/v1/chambers/launch` returns `503 SandboxNotIsolated`, audited as `chamber.launch.blocked`; case-creation and Sentinel auto-detonation record the refusal in `detonationError`). A passing probe is cached for 5 minutes and re-checked automatically on subsequent launches so flushed rules are caught promptly; once you apply the rules below, either click **Check Connections** or launch a chamber directly to clear the block without a restart. Only set `NEKO_ALLOW_UNVERIFIED_FIREWALL=true` (default `false`) in non-production test environments without Linux host firewalls.

### Production Linux Host Firewall Hardening (`DOCKER-USER`)

These rules leave Squid as the only way from Neko chambers to other networks, and close the services of the host. Equivalent `nftables` (`inet` `input` + `forward` hooks matching `iifname "$bridge"`), `ufw`, or `firewalld` rules using `DROP` or ICMP `REJECT` also pass the probe (avoid `--reject-with tcp-reset`, and block both TCP and UDP — not TCP alone):

```bash
# Run as root after the stack has started, after a restart, and whenever Caddy or the egress proxy was created anew
bridge="br-$(docker network inspect ninelives_detonation_net --format '{{slice .Id 0 12}}')"
address() { docker inspect "$1" --format '{{(index .NetworkSettings.Networks "ninelives_detonation_net").IPAddress}}'; }

# The services of the host itself, such as SSH
iptables -I INPUT -i "$bridge" -m conntrack --ctstate NEW -j DROP

# Each command puts its rule in front of the earlier ones, so the one that drops everything comes first here
iptables -I DOCKER-USER -i "$bridge" ! -o "$bridge" -j DROP
iptables -I DOCKER-USER -i "$bridge" -s "$(address ninelives-egress-proxy)" -j RETURN
iptables -I DOCKER-USER -i "$bridge" -s "$(address ninelives-caddy)" -j RETURN
iptables -I DOCKER-USER -i "$bridge" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
```

After running the commands, open **System** as a `PlatformAdmin` and click **Check Connections**: `Neko chamber firewall` should change from `Failing` to `Works` and the start-up warning should disappear.

#### Optional: blocking chamber-to-chamber lateral traffic (`enable_icc: "false"`)

By default Docker allows containers on the same bridge (`detonation_net`, `10.219.3.0/26`) to reach each other so Caddy and `egress-proxy` can talk to chambers without extra host rules. If multiple analysts run untrusted Neko chambers concurrently on the same host and you want to prevent a compromised chamber from probing a sibling chamber's internal port (`8080`), disable inter-container communication on `detonation_net` in `docker-compose.override.yml` and permit only the two required intra-bridge flows (`caddy -> chamber:8080` and `chamber -> egress-proxy:3128`):

```yaml
# docker-compose.override.yml
networks:
  detonation_net:
    driver_opts:
      com.docker.network.bridge.enable_icc: "false"
```

First burn or stop every running Neko chamber (chambers run outside Compose, and Docker refuses to remove `ninelives_detonation_net` while any container is still attached). Then recreate the network (`docker compose down && docker compose up -d`), run the base `INPUT` and `DOCKER-USER` commands above first, and **then** run these three `DOCKER-USER` allow rules so `iptables -I` places them at the top of `DOCKER-USER` with `-j ACCEPT` (above both the base `-j RETURN` rules and Docker's own `enable_icc: "false"` `DROP` rule):

```bash
caddy_ip="$(address ninelives-caddy)"
proxy_ip="$(address ninelives-egress-proxy)"
iptables -I DOCKER-USER -i "$bridge" -o "$bridge" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -I DOCKER-USER -i "$bridge" -o "$bridge" -s "$caddy_ip" -p tcp --dport 8080 -j ACCEPT
iptables -I DOCKER-USER -i "$bridge" -o "$bridge" -d "$proxy_ip" -p tcp --dport 3128 -j ACCEPT
```

Verify that a chamber still opens via Caddy and reaches the internet through Squid, while a direct TCP connection from one chamber to another chamber's `10.219.3.x:8080` times out.

## In Azure

Use a virtual machine with a managed disk and the production Compose stack, and a second one for Kasm in a subnet of its own. The repository has templates for the playbooks and the ledger in Sentinel, and none for machines, networks or firewalls.

- **Secrets:** NineLives reads them from its environment and does not ask Key Vault. The [runbook](/getting-started/operations) has a script that fetches them at the start.
- **Identity:** give the machine a managed identity for Sentinel and Defender, so there is no client secret that expires.
- **Kasm:** its subnet needs the internet, and no way into your other networks or to `169.254.169.254`, which hands out the identity of the machine.

::: warning Not on Azure Container Apps
NineLives keeps its data in SQLite, which [does not work on a network file system](https://www.sqlite.org/wal.html). The only storage of Azure Container Apps that outlives a restart is Azure Files.
:::

::: details On AKS
This repository has no manifests for Kubernetes, and nobody has tested NineLives on AKS. Whoever writes them needs to know:

- **One replica,** with the strategy `Recreate`. Two instances on one database are not supported, and a rolling update would start a second one.
- **A managed disk** (`ReadWriteOnce`) at `/data`, with `fsGroup: 1654`. `/tmp` is an `emptyDir`, and the root file system can be read-only.
- **Security context:** `runAsUser: 1654`, `runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`.
- **Probes:** `/healthz` for liveness. `/readyz` for readiness also fails when somebody has changed the ledger, and the console is then unreachable for the investigation, so use it for an alert instead. Allow several minutes for the first start after an upgrade.
- **Settings** are the environment variables in `docker-compose.yml`, those with secrets from a Kubernetes secret. Set `Security__TrustedProxyCidrs__0` to the network of the ingress controller.
- **Cyberbro** has no authentication. A network policy has to let nobody but NineLives reach it.
:::

## The program

NineLives is compiled to one native Linux program of about 30 MB with .NET 11, and the files of the console lie next to it. The image has no shell, no `curl` and no package manager. It runs as a user without rights (`1654`), with a read-only file system and without capabilities. CI starts the image exactly like this and tests it.

The code is split into four projects: `Core` has the checks, `Security` the sign-in and the protection of requests, `Orchestrator` the database and everything that talks to other services, and `Api` the endpoints and the console. [ARCHITECTURE.md](https://github.com/jusso-dev/ninelives/blob/main/docs/ARCHITECTURE.md) has more for people who change it.
