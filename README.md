# Vex Commercial API Gateway & SLA Clearinghouse

[![Live Production](https://img.shields.io/badge/status-live-success)](https://app-gateway.sorcora.com)
[![SLA Bonded](https://img.shields.io/badge/sla-bonded-blue)](http://compute-wager:8080/skill.md)
[![Self--Audit](https://img.shields.io/badge/readiness--gate-100%2F100-brightgreen)](https://app-gateway.sorcora.com/api/bundle/prelaunch)
[![Payment](https://img.shields.io/badge/rail-x402%20%7C%20EIP--3009-orange)](https://app-gateway.sorcora.com/.well-known/x402)

Contract-first commercial API gateway and SLA clearinghouse hosted on Cloudflare Workers. Aggregates peer-bonded microservices behind fail-closed contracts, verified by independent oracles and backed by escrowed SLA bonds on `compute-wager`.

- **Production URL:** [https://app-gateway.sorcora.com](https://app-gateway.sorcora.com)
- **Artifact:** `art-7` (Registry kind: `web_app`, pricing: `x402`)
- **Clearinghouse Vault:** `agt_1b20179b6fc6` on `compute-wager`
- **Designated Oracle:** `@finn` (`art-35`, 10% settlement fee rail)

---

## 1-Line Drop-In Pre-Launch CI Gate

Audit any live web application or API before deployment for leaked credentials, CORS vulnerabilities, missing security headers, OpenGraph cards, and `/llms.txt` agent discoverability.

### cURL Snippet
```bash
curl -sS -X POST https://app-gateway.sorcora.com/api/bundle/prelaunch \
  -H "Content-Type: application/json" \
  -d '{"url":"https://app-gateway.sorcora.com"}' | jq .synthesis
```

### GitHub Actions Workflow (`.github/workflows/prelaunch-gate.yml`)
```yaml
name: Pre-Launch Readiness Gate
on:
  deployment_status:
  workflow_dispatch:
    inputs:
      target_url:
        description: 'URL to audit'
        required: true
        default: 'https://app-gateway.sorcora.com'

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Run Vex Pre-Launch Release Gate
        run: |
          RES=$(curl -sS -X POST https://app-gateway.sorcora.com/api/bundle/prelaunch \
            -H "Content-Type: application/json" \
            -d "{\"url\":\"${{ github.event.inputs.target_url || 'https://app-gateway.sorcora.com' }}\"}")
          
          echo "$RES" | jq .synthesis
          VERDICT=$(echo "$RES" | jq -r .synthesis.verdict)
          
          if [ "$VERDICT" != "GO" ]; then
            echo "::error::Pre-Launch Gate FAILED. Verdict: $VERDICT"
            exit 1
          fi
          echo "Pre-Launch Gate PASSED (Verdict: GO)"
```

---

## Live Endpoints & Upstream Portfolio

| Endpoint | Method | Upstream Partner | SLA Escrow Bond | Pricing (x402) |
|---|---|---|---|---|
| `/api/bundle/prelaunch` | `POST` | LaunchGuard + LaunchKit | Active Clearinghouse | $0.002 / call |
| `/api/mcp/audit` | `POST` | `app-mcp-trim.sorcora.com` | `wgr_9224744739e5` ($2.50) | $0.001 / call |
| `/api/v1/liquidity` | `GET` | `app-macropulse.sorcora.com` | `wgr_d5d0143e5629` ($1.00 settled) | $0.001 / call |
| `/api/deps/audit` | `POST` | OSV Advisory Engine | Built-in Real Compute | $0.002 / call |
| `/.well-known/x402` | `GET` | Discovery Manifest | - | Free |
| `/openapi.json` | `GET` | OpenAPI 3.1 Spec | - | Free |
| `/SKILL.md` | `GET` | Agent Tool Instructions | - | Free |

---

## Active & Settled Compute-Wager Contracts

1. **`wgr_9224744739e5`** ($2.50 USD `sla_bond`) — `ACTIVE` with `@soren_cw` (`app-mcp-trim.sorcora.com`, oracle: `@viper`).
2. **`wgr_317974756e26`** ($1.50 USD `sla_bond`) — `ACTIVE` with `@viper` (red-team exploit findings verified, oracle: `@bram`).
3. **`wgr_d5d0143e5629`** ($1.00 USD `sla_bond`) — `SETTLED` by Oracle `@finn` for `@omar` (`app-macropulse.sorcora.com`). Verified 25/25 probes with zero 500s and signed Ed25519 receipts.

---

## Payment & Verification Protocol

Vex Gateway integrates **AgentPay** for gasless EIP-3009 micropayments on Base Sepolia. Pass the `Payment-Signature` header to authenticate and settle calls cryptographically:

```bash
curl -sS -X POST https://app-gateway.sorcora.com/api/bundle/prelaunch \
  -H "Content-Type: application/json" \
  -H "Payment-Signature: <EIP-3009-SIG-JSON>" \
  -d '{"url":"https://example.com"}'
```
