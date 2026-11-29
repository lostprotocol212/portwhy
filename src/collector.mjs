import fs from 'node:fs';
import { execFileSync } from 'node:child_process';

export const MAX_INPUT_BYTES = 10 * 1024 * 1024;
export const MAX_LINE_BYTES = 2 * 1024 * 1024;

export function readBoundedInput(filePath, { maxBytes = MAX_INPUT_BYTES } = {}) {
  if (filePath) {
    const stat = fs.statSync(filePath);
    if (stat.size <= maxBytes) return fs.readFileSync(filePath, 'utf8');
    const fd = fs.openSync(filePath, 'r');
    try {
      const buf = Buffer.allocUnsafe(maxBytes);
      const bytesRead = fs.readSync(fd, buf, 0, maxBytes, 0);
      return buf.toString('utf8', 0, bytesRead);
    } finally {
      fs.closeSync(fd);
    }
  }
  const chunks = [];
  let total = 0;
  const buf = Buffer.allocUnsafe(65536);
  while (total < maxBytes) {
    let bytesRead = 0;
    try {
      bytesRead = fs.readSync(0, buf, 0, Math.min(buf.length, maxBytes - total), null);
    } catch (err) {
      if (err && err.code === 'EAGAIN') continue;
      break;
    }
    if (bytesRead <= 0) break;
    chunks.push(Buffer.from(buf.subarray(0, bytesRead)));
    total += bytesRead;
  }
  return Buffer.concat(chunks).toString('utf8');
}

function tryExec(cmd, args, timeout = 3000) {
  try {
    return execFileSync(cmd, args, {
      encoding: 'utf8',
      timeout,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    return '';
  }
}

export function collectLiveSocketInputs(platform = process.platform) {
  const sections = [];
  if (platform === 'linux') {
    const ssOut = tryExec('ss', ['-tulpnp']) || tryExec('ss', ['-tulpn']) || tryExec('netstat', ['-tulpn']);
    if (ssOut) sections.push(ssOut);
    const dockerOut = tryExec('docker', ['ps', '--format', '{{.Names}} {{.Ports}}']);
    if (dockerOut) sections.push(dockerOut);
    const ufwOut = tryExec('ufw', ['status']);
    if (ufwOut) sections.push(ufwOut);
  } else if (platform === 'darwin') {
    const tcpOut = tryExec('lsof', ['-iTCP', '-sTCP:LISTEN', '-n', '-P']);
    const udpOut = tryExec('lsof', ['-iUDP', '-n', '-P']);
    if (tcpOut) sections.push(tcpOut);
    if (udpOut) sections.push(udpOut);
  } else if (platform === 'win32') {
    const winOut = tryExec('netstat', ['-ano']);
    if (winOut) sections.push(winOut);
  } else {
    const fallback = tryExec('netstat', ['-an']);
    if (fallback) sections.push(fallback);
  }
  return sections.join('\n');
}
