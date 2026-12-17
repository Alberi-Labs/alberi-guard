// Roda NO servidor, só lendo: ssh usuario@host 'node - --horas 24' < vigia.mjs
// Resume o access.log do nginx (formato combined): força bruta, armadilhas, scanners, robôs de IA e rajadas.
import { createReadStream, readdirSync, statSync } from 'node:fs';
import { createGunzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import { join } from 'node:path';

const arg = (nome, padrao) => {
  const i = process.argv.indexOf(`--${nome}`);
  return i > -1 ? process.argv[i + 1] : padrao;
};
const HORAS = Number(arg('horas', '24'));
const PASTA = arg('pasta', '/var/log/nginx');
const desde = Date.now() - HORAS * 3600_000;

const LINHA = /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) (\d+|-) "[^"]*" "([^"]*)"/;
const MESES = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const LOGIN = /(login|signin|sign-in|entrar|auth\/codigo|forgot|reset-password|recuperar)/i;
const ARMADILHA = /(^\/\.env|^\/\.git|\/\.(aws|ssh|docker|vscode|npmrc|htpasswd)|^\/wp-|xmlrpc|\.php($|\?)|phpmyadmin|adminer|^\/actuator|^\/cgi-bin|vendor\/phpunit|server-status|^\/acesso-interno|\.(sql|bak)$)/i;
const FERRAMENTAS = /(sqlmap|nikto|nuclei|zgrab|masscan|nmap|wpscan|dirbuster|gobuster|ffuf|feroxbuster|hydra|acunetix|nessus|openvas|wfuzz|httpx|zmeu|censys|shodan|python-requests|python-urllib|aiohttp|Go-http-client|curl\/|Wget|libwww|okhttp|axios\/|node-fetch|undici|HeadlessChrome|PhantomJS|Puppeteer|Playwright)/i;
const ROBOS_IA = /(GPTBot|ChatGPT-User|OAI-SearchBot|ClaudeBot|Claude-User|anthropic-ai|CCBot|Google-Extended|PerplexityBot|Bytespider|Amazonbot|Applebot-Extended|meta-externalagent|Diffbot|cohere-ai|YouBot|ImagesiftBot|Timpibot)/i;

function quando(t) {
  const m = t.match(/^(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})$/);
  if (!m) return NaN;
  const utc = Date.UTC(+m[3], MESES[m[2]], +m[1], +m[4], +m[5], +m[6]);
  const off = (+m[8] * 60 + +m[9]) * 60_000 * (m[7] === '+' ? 1 : -1);
  return utc - off;
}

const ips = new Map();
const global = { linhas: 0, status: {}, ferramentas: {}, robosIa: {}, armadilhas: {} };
const ip = (x) => {
  let r = ips.get(x);
  if (!r) ips.set(x, (r = { total: 0, s401: 0, s403: 0, s404: 0, s429: 0, s5xx: 0, bytes: 0, loginFalhas: 0, loginTentativas: 0, armadilhas: 0, ferramenta: '', minuto: '', noMinuto: 0, picoMinuto: 0, caminhos: new Set() }));
  return r;
};

function registrar(l) {
  const m = l.match(LINHA);
  if (!m) return;
  const t = quando(m[2]);
  if (!(t >= desde)) return;
  const [, end, , metodo, caminho, st, bytes, ua] = m;
  const s = Number(st);
  global.linhas++;
  global.status[st] = (global.status[st] ?? 0) + 1;
  const r = ip(end);
  r.total++;
  r.bytes += bytes === '-' ? 0 : Number(bytes);
  if (s === 401) r.s401++;
  else if (s === 403) r.s403++;
  else if (s === 404) r.s404++;
  else if (s === 429) r.s429++;
  else if (s >= 500) r.s5xx++;
  const so = caminho.split('?')[0];
  if (metodo === 'POST' && LOGIN.test(so)) {
    r.loginTentativas++;
    if (s === 401 || s === 403 || s === 429 || s === 422 || s === 400) r.loginFalhas++;
  }
  if (ARMADILHA.test(so)) {
    r.armadilhas++;
    if (r.caminhos.size < 8) r.caminhos.add(so.slice(0, 80));
    const chave = so.slice(0, 60);
    global.armadilhas[chave] = (global.armadilhas[chave] ?? 0) + 1;
  }
  const f = ua.match(FERRAMENTAS);
  if (f) {
    r.ferramenta = f[1];
    global.ferramentas[f[1]] = (global.ferramentas[f[1]] ?? 0) + 1;
  }
  const ia = ua.match(ROBOS_IA);
  if (ia) global.robosIa[ia[1]] = (global.robosIa[ia[1]] ?? 0) + 1;
  const minuto = m[2].slice(0, 17);
  if (minuto === r.minuto) r.noMinuto++;
  else {
    r.minuto = minuto;
    r.noMinuto = 1;
  }
  if (r.noMinuto > r.picoMinuto) r.picoMinuto = r.noMinuto;
}

async function ler(arquivo) {
  const fluxo = arquivo.endsWith('.gz') ? createReadStream(arquivo).pipe(createGunzip()) : createReadStream(arquivo);
  const rl = createInterface({ input: fluxo, crlfDelay: Infinity });
  for await (const l of rl) registrar(l);
}

const arquivos = readdirSync(PASTA)
  .filter((f) => /^access\.log(\.\d+)?(\.gz)?$/.test(f))
  .map((f) => ({ f: join(PASTA, f), mtime: statSync(join(PASTA, f)).mtimeMs }))
  .filter((x) => x.mtime >= desde)
  .sort((a, b) => b.mtime - a.mtime);
// O arquivo anterior ao período ainda pode ter o começo da janela.
const todos = readdirSync(PASTA).filter((f) => /^access\.log(\.\d+)?(\.gz)?$/.test(f)).map((f) => ({ f: join(PASTA, f), mtime: statSync(join(PASTA, f)).mtimeMs })).sort((a, b) => b.mtime - a.mtime);
const proximo = todos[arquivos.length];
if (proximo) arquivos.push(proximo);

for (const a of arquivos) await ler(a.f);

const top = (campo, n = 15, min = 1) =>
  [...ips.entries()]
    .filter(([, r]) => r[campo] >= min)
    .sort((a, b) => b[1][campo] - a[1][campo])
    .slice(0, n)
    .map(([end, r]) => ({ ip: end, [campo]: r[campo], total: r.total, ferramenta: r.ferramenta || undefined, caminhos: r.caminhos.size ? [...r.caminhos] : undefined }));

process.stdout.write(
  JSON.stringify({
    horas: HORAS,
    desde: new Date(desde).toISOString(),
    arquivos: arquivos.map((a) => a.f),
    ...global,
    ipsDistintos: ips.size,
    forcaBruta: top('loginFalhas', 15, 10),
    armadilhasPorIp: top('armadilhas', 15, 1),
    rajadas: top('picoMinuto', 10, 300),
    maisNegados: top('s401', 10, 50),
    maisVolume: top('bytes', 10, 50_000_000),
    comFerramenta: [...ips.entries()].filter(([, r]) => r.ferramenta).sort((a, b) => b[1].total - a[1].total).slice(0, 15).map(([end, r]) => ({ ip: end, ferramenta: r.ferramenta, total: r.total, s404: r.s404 })),
  }),
);
