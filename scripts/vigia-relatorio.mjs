// Converte o resumo do vigia em achados (relatório semanal) e, com --avisar, manda o que é urgente ao WhatsApp.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { avisar } from './aviso.mjs';

const dir = process.argv[2] ?? 'gg';
const AVISAR = process.argv.includes('--avisar');
const APP = process.env.GG_APP || process.env.GG_REPO || 'servidor';
const achados = [];
const avisos = [];
const add = (severidade, titulo, local, detalhe = '', correcao = '') => achados.push({ severidade, titulo, local, detalhe, correcao });

const bruto = join(dir, 'vigia-bruto.json');
let v = null;
try {
  v = existsSync(bruto) ? JSON.parse(readFileSync(bruto, 'utf8')) : null;
} catch (e) {
  avisos.push(`resumo do vigia ilegível: ${e.message}`);
}
if (!v) avisos.push('vigia sem dados (SSH ou permissão de leitura do log)');
else if (!v.linhas) avisos.push(`nenhuma linha de log no período de ${v.horas}h; conferir permissão do grupo adm`);
else {
  const periodo = `últimas ${v.horas}h`;
  for (const f of v.forcaBruta ?? [])
    add(f.loginFalhas >= 200 ? 'critico' : 'alto', `Força bruta em andamento: ${f.ip}`, `nginx ${periodo}`, `${f.loginFalhas} logins falhos de ${f.total} requisições${f.ferramenta ? `, ferramenta ${f.ferramenta}` : ''}.`, 'Bloquear o IP na Cloudflare e conferir se o limite de tentativas está respondendo 429');
  const arm = v.armadilhasPorIp ?? [];
  if (arm.length)
    add('medio', `${arm.length} IPs fazendo reconhecimento (caminhos de armadilha)`, `nginx ${periodo}`, arm.slice(0, 8).map((a) => `${a.ip} (${a.armadilhas}x: ${(a.caminhos ?? []).slice(0, 3).join(' ')})`).join('; '), 'Kit de armadilhas bloqueia esses IPs automaticamente');
  const ATAQUE = /sqlmap|nikto|nuclei|wpscan|hydra|acunetix|nessus|openvas|gobuster|ffuf|feroxbuster|dirbuster|wfuzz|masscan|zgrab/i;
  const ferr = Object.entries(v.ferramentas ?? {}).filter(([n]) => ATAQUE.test(n));
  if (ferr.length)
    add('alto', `Ferramentas de ataque no log: ${ferr.map(([n, c]) => `${n} (${c})`).join(', ')}`, `nginx ${periodo}`, (v.comFerramenta ?? []).filter((c) => ATAQUE.test(c.ferramenta)).slice(0, 5).map((c) => `${c.ip} ${c.ferramenta} ${c.total} req`).join('; '), 'Regra WAF na Cloudflare bloqueando esses user-agents');
  for (const r of v.rajadas ?? [])
    add('medio', `Rajada de ${r.picoMinuto} requisições num minuto: ${r.ip}`, `nginx ${periodo}`, `${r.total} requisições no período${r.ferramenta ? `, ${r.ferramenta}` : ''}.`, 'Limite global por IP');
  for (const r of v.maisVolume ?? [])
    add('baixo', `Volume alto baixado por ${r.ip}: ${(r.bytes / 1e6).toFixed(0)} MB`, `nginx ${periodo}`, `${r.total} requisições. Pode ser raspagem.`, 'Conferir o que foi baixado');
  const ia = Object.entries(v.robosIa ?? {});
  if (ia.length)
    add('baixo', `Robôs de IA visitaram: ${ia.map(([n, c]) => `${n} ${c}x`).join(', ')}`, `nginx ${periodo}`, '', 'Bloquear AI Scrapers na Cloudflare se não quiser o conteúdo lido');
}

const info = v ? { vigia: { horas: v.horas, linhas: v.linhas, ipsDistintos: v.ipsDistintos, status429: v.status?.['429'] ?? 0, status5xx: Object.entries(v.status ?? {}).filter(([s]) => s.startsWith('5')).reduce((a, [, n]) => a + n, 0) } } : {};
writeFileSync(join(dir, 'vigia.json'), JSON.stringify({ achados, avisos, info }, null, 2));
console.log(`vigia: ${achados.length} achados`);

if (AVISAR) {
  const urgentes = achados.filter((a) => a.severidade === 'critico' || a.severidade === 'alto');
  if (urgentes.length)
    await avisar(
      [`🛡️ Alberi Guard, vigia (${APP}): ${urgentes.length} alerta(s) nas últimas ${v.horas}h`, ...urgentes.slice(0, 6).map((a) => `• ${a.titulo}\n  ${a.detalhe.slice(0, 180)}`), process.env.GG_RUN_URL ?? ''].join('\n'),
    );
}
