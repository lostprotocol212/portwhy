#!/usr/bin/env node
import { execSync } from 'node:child_process';
import fs from 'node:fs';
import { auditSocketsText } from '../src/index.mjs';
const file = process.argv.slice(2).find((a) => !a.startsWith('-'));
const raw = file ? fs.readFileSync(file, 'utf8') : execSync('ss -tulpn 2>/dev/null || netstat -tulpn', { encoding: 'utf8' });
console.log(JSON.stringify(auditSocketsText(raw), null, 2));