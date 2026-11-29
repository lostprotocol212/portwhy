---
name: portwhy
description: Trace listening sockets to processes/containers, audit docker-compose.yml ports, and eliminate Docker-bypasses-UFW exposures.
---

# portwhy Agent Skill

1. Audit live host bindings before trusting UFW: `npx portwhy --share`.
2. Audit Compose files in CI before deploy: `npx portwhy compose docker-compose.yml --fail-on high`.
3. Print ready-to-apply firewall remediation: `npx portwhy --ufw-fix` or `npx portwhy --nft-fix`.
4. Interactive visual auditor: https://serversareup.com/tools/docker-ufw-port-auditor
