# portwhy

[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Zero Dependencies](https://img.shields.io/badge/dependencies-0-emerald.svg)](#) [![MCP Ready](https://img.shields.io/badge/MCP-stdio-purple.svg)](#mcp-mode)

Cross-platform zero-dependency listening socket tracer (`ss` / `netstat` / `lsof` / `docker ps` / `ufw`) that flags **Docker-bypasses-UFW** exposures before bots find your databases.

![portwhy preview](assets/demo.svg)

## Quickstart (Zero Install)

```bash
# Audit live listening sockets on Linux, macOS, or Windows
npx portwhy

# Analyze piped Linux socket + Docker output
(ss -tulpn; docker ps --format "{{.Names}} {{.Ports}}"; ufw status) | npx portwhy

# Print ready-to-apply /etc/ufw/after.rules DOCKER-USER block
npx portwhy --ufw-fix

# Export copy-paste Markdown audit or Network Designer topology JSON
npx portwhy --share
npx portwhy --topology-json
```

## MCP Mode

```json
{ "mcpServers": { "portwhy": { "command": "npx", "args": ["portwhy@1.1.0", "--mcp"] } } }
```

Browser version + automatic `DOCKER-USER` rule generator: [serversareup.com/tools/docker-ufw-port-auditor](https://serversareup.com/tools/docker-ufw-port-auditor) & [Network Designer](https://serversareup.com/network-designer).
