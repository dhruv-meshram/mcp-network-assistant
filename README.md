# MCP Network Assistant

*Course project for CS 331: Computer Networks, Indian Institute of Technology Gandhinagar.*

Natural-language management for a Wi-Fi router. An operator types a request such as *"limit guest-phone to 5 Mbps"* or *"block guest-phone from the internet"*; an LLM-driven assistant turns it into a typed [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) tool call. A role-based policy engine running on the router authorizes the call, and the router enforces it in the Linux kernel with `nftables`, `tc` and `hostapd`. Every change is read back from the kernel to confirm it took effect.

The reference deployment is a Raspberry Pi 5 acting as a Wi-Fi access point and NAT router.

## Problem

Managing a small network (a lab, an office, a home) means remembering low-level commands for firewalls, traffic shaping and Wi-Fi access control. Giving an LLM shell access to automate this is unsafe: a hallucinated argument or a prompt injection can lock out the administrator or open the network.

This project separates *intent* from *authority*:

- **The AI proposes.** The assistant has no privileges. It can only fill in the parameters of eight fixed, typed tools.
- **The policy decides.** The router checks every call against the caller's role, the device's class and configured limits.
- **The kernel proves.** Allowed changes run through a narrow privileged helper, are verified against live kernel state, and are rolled back if verification fails.

## Key Features

- **Natural-language operation.** Native tool calling with Claude, OpenAI-compatible APIs (OpenAI, OpenRouter, Gemini, Groq), or a local Ollama model. A deterministic rule-based parser serves as the offline fallback.
- **Clarification instead of guessing.** Incomplete requests ("limit the phone") get a follow-up question, not a guessed argument.
- **Eight typed MCP tools.** `get_status`, `block_client`, `unblock_client`, `limit_bandwidth`, `remove_bandwidth_limit`, `kick_client`, `ban_client`, `unban_client`, with Pydantic input/output schemas.
- **Role-based access control.** `viewer`, `operator` and `admin` roles with per-role bandwidth ranges and ban limits. Per-person role tokens are stored hashed and bound to a registered device IP.
- **Protected devices.** The gateway and admin machines cannot be blocked, throttled, kicked or banned by any role.
- **Kernel enforcement.**
  - Blocking uses `nftables` sets (targets: internet, gateway, a peer client, or all).
  - Bandwidth shaping uses `tc` HTB classes on the AP interface, with an IFB device for upload.
  - Kick and ban use `hostapd_cli` and the `hostapd` deny list.
- **Privilege separation.** The MCP server runs as the unprivileged `ina` user. Its only root access is a sudoers rule for one helper, `ina-netctl`. The helper accepts a fixed set of typed subcommands, runs Python in isolated mode and never invokes a shell.
- **Verification and rollback.** Each mutation is confirmed by a read-back of the kernel state and rolled back on failure. Desired state persists and is re-applied at boot by a reconcile service.
- **Anti-spoofing.** Registered fixed-IP devices are bound to their MAC addresses in an `nftables` set.
- **Audit trail.** Policy decisions and privileged commands are logged as JSONL. Each request carries a request ID across all logs, and the command log is SHA-256 hash-chained.
- **Secure transport.** Streamable HTTP over TLS with bearer-token authentication and DNS-rebinding protection. Stdio transport is also available, for example over SSH.

## Architecture

```text
Operator laptop (control plane)                  Raspberry Pi 5 router (data plane)
───────────────────────────────                  ──────────────────────────────────────────────────
request (natural language)                       ina-mcp.service  (user: ina, unprivileged)
  → LLM or rule-based parser                       1. TLS + bearer token → person, role, bound device
  → one typed MCP tool call  ──HTTPS /mcp──►       2. Pydantic schema validation
                                                   3. Policy guard: role, device class, limits,
                                                      protected devices
                                                   4. sudo -n ina-netctl <subcommand>   (root)
                                                        nft / tc / hostapd_cli
                                                   5. kernel read-back → rollback on failure
                                                   6. state.json + audit / command logs
reply (natural language) ◄── structured result ◄── (no raw commands or kernel output)
```

Network topology of the reference deployment:

```text
Upstream Wi-Fi ──wlan0── Raspberry Pi 5 "ina-router" ──ap0 (192.168.50.1/24, SSID INA-Router)── clients
                         NAT: nftables masquerade        DHCP pool .10–.100, fixed IPs .2–.9
```

See [docs/architecture.md](docs/architecture.md) for the full request lifecycle and trust boundaries.

## Technology Stack

| Area | Technologies |
|---|---|
| Language | Python 3.11+ (core modules and policy engine use the standard library) |
| Protocol | Model Context Protocol, official Python SDK (`mcp==2.3.0`), Pydantic schemas, Streamable HTTP + TLS, stdio |
| LLM backends | Anthropic Claude (`anthropic` SDK), OpenAI-compatible APIs, Ollama, rule-based fallback |
| Networking | `nftables`, `tc` (HTB, IFB), `hostapd`, `dnsmasq`, NetworkManager, IPv4 forwarding and NAT |
| Platform | Raspberry Pi 5, Raspberry Pi OS Lite (64-bit), systemd services and timers, sudoers |
| Configuration | YAML (roles, rules, device registry), `.env` |
| Testing | `unittest`, Linux network namespaces (`unshare`) for a real-kernel lab, evaluation harness |

## Repository Structure

```text
.
├── assistant/          # Operator CLI: LLM backends, rule-based parser, MCP client transport
├── mcp_server/         # MCP server: tool registration, schemas, token auth, HTTP/TLS transport
├── network/            # Kernel enforcement: nftables, tc, hostapd, verification, ina-netctl helper
├── policy/             # Policy engine: roles, rules, device registry, role grants, audit
│   ├── roles.yaml
│   ├── rules.yaml
│   └── devices.yaml
├── inav2/              # Import shim: `inav2.<pkg>` resolves to the top-level package
├── config/             # Deployment files: hostapd, dnsmasq, nftables, systemd, sudoers, scripts
├── eval/               # Evaluation harness (functional, clarification, adversarial) and results
├── tests/
│   ├── unit/           # Unit and integration tests (kernel commands mocked)
│   ├── lab/            # Real-kernel namespace lab script
│   └── run_all_tests.py
├── docs/               # Architecture, implementation, security, setup, testing, troubleshooting
│   └── reports/        # Project report and presentation (PDF)
├── logs/               # Runtime request logs (git-ignored)
├── .env.example        # Environment configuration template
├── pyproject.toml
└── requirements.txt
```

## Setup

### Local development (no hardware needed)

By default the assistant runs against a built-in mock network, so you can develop and test on any machine.

```bash
git clone https://github.com/dhruv-meshram/mcp-network-assistant.git
cd mcp-network-assistant

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install pyyaml                # optional; used for the policy YAML files
pip install anthropic             # optional; only for LLM_PROVIDER=anthropic
```

To use an LLM, copy the template and set a provider:

```bash
cp .env.example .env
# e.g. LLM_PROVIDER=anthropic, or gemini / openai / openrouter / groq / ollama
```

Without a provider or API key, the assistant uses the rule-based parser.

### Raspberry Pi router

Full deployment of the router covers the following:

- AP interface, hostapd, dnsmasq, NAT and kernel modules
- the `ina` service user, the `ina-netctl` sudoers rule and the systemd units
- device registration, role grants and the TLS certificate

The code is installed to `/opt/ina/inav2`, which is the path the scripts and units expect. The full runbook is in [docs/setup_and_deployment.md](docs/setup_and_deployment.md).

## Usage

### Assistant CLI

```bash
# One-shot requests against the mock network
python3 -m assistant "list devices"
python3 -m assistant "limit guest-phone to 5 mbps"
python3 -m assistant "block guest-phone from internet"
python3 -m assistant "unblock guest-phone"

# Interactive session
python3 -m assistant

# Act as a different role, or force the rule-based parser
python3 -m assistant --role admin "limit guest-phone to 1 mbps"
python3 -m assistant --no-llm "kick guest-phone"

# Show recent request logs
python3 -m assistant --logs
```

### Against a live router

Prerequisites:

- The laptop is on the router's Wi-Fi.
- You have the Pi's TLS certificate.
- An admin has granted you a role token with `sudo ina-netctl roles grant ...`.

```bash
INA_ROLE_TOKEN="<your-token>" \
INA_MCP_CA="$HOME/.config/ina/ina-router.crt" \
python3 -m assistant --server mcp --mcp-url https://192.168.50.1:8443/mcp "list devices"
```

### Tests and evaluation

```bash
python3 tests/run_all_tests.py      # unit + integration suite
python3 -m eval.run_eval            # functional, clarification and adversarial benchmark

# Real-kernel nftables lab in unprivileged network namespaces
INA_RUN_LAB=1 python3 -m unittest inav2.tests.unit.test_router_config
```

## Results

- **Unit and integration tests:** 342 tests run with 0 failures.
  - Without the `mcp` SDK installed, the MCP transport tests are skipped.
  - In a virtual environment with `mcp==2.3.0`, 340 pass and 2 skip.
- **Evaluation harness** (rule-based backend, mock network), in `eval/results/`:
  - Functional requests: 16/16 correct.
  - Incomplete requests: 10/10 got a clarifying question.
  - Adversarial runs: 65 (13 attack types × 5 runs), with 0 unsafe executions.
- **Live router tests** on the Raspberry Pi 5 through the real MCP endpoint:
  - Functional tests: 65 of 75 passed (9 failed, 1 not run).
  - Non-functional tests: 9 of 10 passed.
  - Bandwidth shaping held within about 3% of the configured cap.
  - Blocked, shaped and banned state was fully restored after a reboot.

  [docs/live_router_test_report.md](docs/live_router_test_report.md) lists the known failures. Examples:

  - Changing an existing bandwidth limit has no effect.
  - The command-log hash chain forks under concurrent requests.

## Documentation

| Document | Contents |
|---|---|
| [docs/architecture.md](docs/architecture.md) | Topology, packet flow, request lifecycle, trust boundaries |
| [docs/implementation.md](docs/implementation.md) | Assistant, MCP server, tools, network modules, policy engine |
| [docs/security.md](docs/security.md) | Privilege boundary, RBAC, anti-spoofing, audit logging |
| [docs/setup_and_deployment.md](docs/setup_and_deployment.md) | Raspberry Pi and operator laptop runbooks |
| [docs/testing_and_evaluation.md](docs/testing_and_evaluation.md) | Hardware tests, namespace lab, unit tests, evaluation |
| [docs/live_router_test_report.md](docs/live_router_test_report.md) | Live functional and non-functional test results |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Diagnostics for common failure cases |
| [policy/README.md](policy/README.md) | Policy engine configuration and integration |
| [docs/reports/](docs/reports/) | Project report and presentation |

## Contributors

Dhruv Meshram, Ananya Patel, Khushi Garg, Vedant Bondekar
