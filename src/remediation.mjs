export function getDockerUserFix() {
  return [
    '# /etc/ufw/after.rules — Prevent Docker published ports from silently bypassing UFW',
    '*filter',
    ':DOCKER-USER - [0:0]',
    '-A DOCKER-USER -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN',
    '-A DOCKER-USER -i eth0 -p tcp -m multiport --dports 80,443 -j RETURN',
    '-A DOCKER-USER -i eth0 -j DROP',
    '-A DOCKER-USER -j RETURN',
    'COMMIT',
  ].join('\n');
}

export function getNftablesFix() {
  return [
    '#!/usr/sbin/nft -f',
    '# Enforce ingress policy on Docker bridge-forwarded traffic cleanly in nftables',
    'table inet portwhy_guard {',
    '  chain forward_docker {',
    '    type filter hook forward priority filter - 10; policy accept;',
    '    iifname "eth0" oifname "docker0" ct state established,related accept',
    '    iifname "eth0" oifname "docker0" tcp dport { 80, 443 } accept',
    '    iifname "eth0" oifname "docker0" counter drop',
    '  }',
    '}',
  ].join('\n');
}
