// Ataque controlado contra o próprio app: só GET nas rotas, POST apenas no login com usuário inexistente.
import { writeFileSync, readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import tls from 'node:tls';
import http from 'node:http';
import { rotasNest } from './rotas.mjs';

const saida = process.argv[2] ?? 'gg';
const raiz = process.argv[3] ?? '.';
const SITE = (process.env.GG_SITE_URL ?? '').replace(/\/+$/, '');
const API = (process.env.GG_API_URL ?? '').replace(/\/+$/, '');
const ROTA_LOGIN = process.env.GG_ROTA_LOGIN ?? '';
const CAMPO_USUARIO = process.env.GG_CAMPO_USUARIO || 'email';
const CAMPO_SENHA = process.env.GG_CAMPO_SENHA || 'password';
const ATIVOS = process.env.GG_TESTES_ATIVOS !== 'false';
const HOST = process.env.GG_HOST ?? '';
const UA = 'Mozilla/5.0 (compatible; Alberi-Guard/1.0)';
// Identifica o scanner para as armadilhas não bloquearem o IP do runner no meio da varredura.
const TOKEN_GUARD = process.env.GG_GUARD_TOKEN ?? '';
const MARCA = TOKEN_GUARD ? { 'x-alberi-guard': TOKEN_GUARD } : {};

const achados = [];
const avisos = [];
const info = {};

const mascarar = (t) => (HOST ? String(t).split(HOST).join('servidor') : String(t));
function add(severidade, titulo, local, detalhe = '', correcao = '') {
  achados.push({
    severidade,
    titulo: mascarar(titulo),
    local: mascarar(local),
    detalhe: mascarar(detalhe),
    correcao,
  });
}

async function req(url, opts = {}) {
  try {
    const r = await fetch(url, {
      redirect: opts.redirect ?? 'manual',
      method: opts.method ?? 'GET',
      headers: { 'user-agent': UA, ...MARCA, ...(opts.headers ?? {}) },
      body: opts.body,
      signal: AbortSignal.timeout(opts.timeout ?? 15000),
    });
    const buf = opts.semCorpo ? '' : await r.text().catch(() => '');
    return { status: r.status, headers: r.headers, body: buf.slice(0, 3_000_000), url };
  } catch (e) {
    return { status: 0, headers: new Headers(), body: '', url, erro: e.cause?.code ?? e.name ?? String(e) };
  }
}

async function emLotes(itens, n, fn) {
  const out = new Array(itens.length);
  let i = 0;
  await Promise.all(
    Array.from({ length: Math.min(n, itens.length) }, async () => {
      while (i < itens.length) {
        const k = i++;
        out[k] = await fn(itens[k], k);
      }
    }),
  );
  return out;
}

const dormir = (ms) => new Promise((r) => setTimeout(r, ms));
const aleatorio = () => randomBytes(6).toString('hex');
const mostrar = (s) => (s.length > 10 ? `${s.slice(0, 4)}...${s.slice(-2)}` : '***');

// Resposta padrão de página inexistente, para não confundir fallback da SPA com arquivo exposto.
async function impressao(base) {
  const r = await req(`${base}/alberi-guard-${aleatorio()}`);
  return { status: r.status, tamanho: r.body.length, body: r.body };
}
const pareceFallback = (r, fb) =>
  r.status === fb.status && Math.abs(r.body.length - fb.tamanho) < 64 || (fb.body && r.body === fb.body);

function cabecalhos(r, nome, html) {
  const h = r.headers;
  const local = `${nome} ${r.url}`;
  if (r.url.startsWith('https') && !h.get('strict-transport-security'))
    add('medio', 'Sem HSTS', local, 'O navegador aceita voltar para HTTP e abre espaço para interceptação.', 'Strict-Transport-Security: max-age=31536000; includeSubDomains');
  if (!h.get('x-content-type-options'))
    add('baixo', 'Sem X-Content-Type-Options', local, '', 'X-Content-Type-Options: nosniff (helmet faz isso)');
  if (html) {
    const csp = h.get('content-security-policy') ?? '';
    if (!csp) add('medio', 'Sem Content-Security-Policy', local, 'Sem CSP, um XSS consegue carregar script de qualquer lugar.', 'Definir CSP no next.config headers() ou middleware');
    if (!h.get('x-frame-options') && !/frame-ancestors/.test(csp))
      add('medio', 'Página pode ser embutida em iframe (clickjacking)', local, '', "X-Frame-Options: DENY ou CSP frame-ancestors 'none'");
    if (!h.get('referrer-policy')) add('baixo', 'Sem Referrer-Policy', local, '', 'Referrer-Policy: strict-origin-when-cross-origin');
  }
  const pb = h.get('x-powered-by');
  if (pb) add('baixo', `Cabeçalho revela a tecnologia: X-Powered-By ${pb}`, local, 'Ajuda robô a escolher o exploit certo.', 'poweredByHeader: false no Next; app.disable("x-powered-by") ou helmet no Nest');
  const sv = h.get('server') ?? '';
  if (/\d/.test(sv)) add('baixo', `Cabeçalho Server revela versão: ${sv}`, local, '', 'server_tokens off no nginx');
}

const SENSIVEIS = [
  ['/.env', /^[A-Z0-9_]+\s*=/m],
  ['/.env.local', /^[A-Z0-9_]+\s*=/m],
  ['/.env.production', /^[A-Z0-9_]+\s*=/m],
  ['/.git/config', /\[core\]/],
  ['/.git/HEAD', /^ref: /],
  ['/docker-compose.yml', /services:/],
  ['/package.json', /"dependencies"/],
  ['/.DS_Store', /Bud1/],
  ['/backup.sql', /(INSERT INTO|CREATE TABLE)/i],
  ['/dump.sql', /(INSERT INTO|CREATE TABLE)/i],
  ['/.vscode/settings.json', /\{/],
  ['/server-status', /Apache Server Status/i],
  ['/phpinfo.php', /phpinfo/i],
  ['/.aws/credentials', /aws_access_key_id/i],
  ['/config.json', /(password|secret|token)/i],
  ['/uploads/', /Index of|<a href=/i],
];

async function arquivosExpostos(base, nome) {
  const fb = await impressao(base);
  await emLotes(SENSIVEIS, 6, async ([p, sinal]) => {
    const r = await req(base + p);
    if (r.status === 200 && !pareceFallback(r, fb) && sinal.test(r.body))
      add('critico', `Arquivo sensível público: ${p}`, `${nome} ${base}${p}`, `Respondeu 200 com ${r.body.length} bytes.`, 'Bloquear no nginx e tirar o arquivo da pasta servida');
  });
  return fb;
}

const DOCS = ['/api-json', '/swagger-json', '/api/docs-json', '/docs-json', '/v3/api-docs', '/swagger.json', '/openapi.json', '/api', '/docs', '/swagger', '/api/docs', '/graphql', '/metrics', '/actuator', '/debug'];

async function documentacao(base, nome) {
  const fb = await impressao(base);
  let spec = null;
  await emLotes(DOCS, 5, async (p) => {
    const r = await req(base + p);
    if (r.status !== 200 || pareceFallback(r, fb)) return;
    if (/"(openapi|swagger)"\s*:/.test(r.body.slice(0, 2000)) && r.body.includes('"paths"')) {
      try {
        spec = JSON.parse(r.body);
      } catch {}
      const n = spec?.paths ? Object.keys(spec.paths).length : '?';
      add('alto', 'Mapa completo da API público (OpenAPI/Swagger)', `${nome} ${base}${p}`, `${n} caminhos com parâmetros e formatos. Uma IA lê isso e monta o ataque rota por rota.`, 'Swagger só fora de produção ou atrás de login (if NODE_ENV !== "production")');
    } else if (/swagger-ui|redoc/i.test(r.body)) {
      add('alto', 'Tela do Swagger pública', `${nome} ${base}${p}`, 'Documentação interativa aberta para qualquer visitante.', 'Desligar em produção ou exigir login');
    } else if (p === '/graphql' && /(errors|data)/.test(r.body)) {
      add('medio', 'GraphQL público', `${nome} ${base}${p}`, 'Confirmar se introspection está desligada.', 'introspection: false em produção');
    } else if (p === '/metrics' && /^# (HELP|TYPE)/m.test(r.body)) {
      add('alto', 'Métricas internas públicas', `${nome} ${base}${p}`, '', 'Restringir /metrics à rede interna');
    }
  });
  return spec;
}

const SEGREDOS = [
  ['critico', 'Chave AWS', /AKIA[0-9A-Z]{16}/g],
  ['critico', 'Chave Asaas', /\$aact_[A-Za-z0-9_]{20,}/g],
  ['critico', 'Chave Anthropic', /sk-ant-[A-Za-z0-9_-]{20,}/g],
  ['critico', 'Chave OpenAI', /sk-(?:proj-)?[A-Za-z0-9_-]{32,}/g],
  ['critico', 'Chave privada', /-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
  ['critico', 'Token GitHub', /gh[pousr]_[A-Za-z0-9]{36}/g],
  ['critico', 'Chave Stripe', /sk_live_[0-9a-zA-Z]{24,}/g],
  ['critico', 'URL de banco com senha', /(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis):\/\/[^:\s"'`/]+:[^@\s"'`]+@/g],
  ['alto', 'Token JWT', /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g],
  ['medio', 'Chave Google (conferir restrição de domínio)', /AIza[0-9A-Za-z_-]{35}/g],
  ['medio', 'Senha ou segredo atribuído no código', /(?:password|senha|secret|api[_-]?key|token)["']?\s*[:=]\s*["'][^"'\s]{12,}["']/gi],
];

async function bundle(base) {
  const r = await req(base, { redirect: 'follow' });
  if (r.status !== 200) {
    avisos.push(`site respondeu ${r.status || r.erro} em ${base}`);
    return;
  }
  cabecalhos(r, 'site', true);
  const origem = new URL(base).origin;
  const scripts = new Set();
  for (const m of r.body.matchAll(/<script[^>]+src=["']([^"']+)["']/g)) scripts.add(new URL(m[1], base).href);
  for (const m of r.body.matchAll(/["'](\/_next\/static\/[^"']+?\.js)["']/g)) scripts.add(origem + m[1]);
  const lista = [...scripts].filter((u) => u.startsWith(origem)).slice(0, 150);
  info.scripts = lista.length;
  const endpoints = new Set();
  const vistos = new Set();
  let mapas = 0;
  await emLotes(lista, 6, async (u, k) => {
    const s = await req(u);
    if (s.status !== 200) return;
    for (const [sev, nome, re] of SEGREDOS) {
      for (const m of s.body.matchAll(re)) {
        const chave = nome + m[0];
        if (vistos.has(chave)) continue;
        vistos.add(chave);
        add(sev, `${nome} no JavaScript público`, u.replace(origem, ''), `Valor ${mostrar(m[0])}. Qualquer visitante ou IA lê este arquivo.`, 'Tirar do front; segredo só no servidor');
      }
    }
    for (const m of s.body.matchAll(/["'`](\/(?:api|v1|v2|proxy)\/[A-Za-z0-9_\-/:{}$.]{2,80})["'`]/g)) endpoints.add(m[1]);
    if (k < 25) {
      const mp = await req(`${u}.map`, { semCorpo: true });
      if (mp.status === 200 && (mp.headers.get('content-type') ?? '').includes('json')) mapas++;
    }
  });
  info.endpointsNoJs = endpoints.size;
  if (mapas)
    add('alto', 'Source maps públicos: código-fonte do front legível', `site ${origem}/_next/static`, `${mapas} arquivo(s) .map baixáveis. Uma IA reconstrói o código original, com comentários e regras.`, 'productionBrowserSourceMaps: false e bloquear *.map no nginx');
  if (endpoints.size)
    add('baixo', `${endpoints.size} caminhos de API visíveis no JavaScript`, `site ${origem}`, `Exemplos: ${[...endpoints].slice(0, 8).join(', ')}`, 'Esperado em SPA; o que importa é cada rota exigir login e conferir a empresa');
}

const ROBOS_IA = ['GPTBot', 'ChatGPT-User', 'OAI-SearchBot', 'ClaudeBot', 'Claude-User', 'anthropic-ai', 'CCBot', 'Google-Extended', 'PerplexityBot', 'Bytespider', 'Amazonbot', 'Applebot-Extended', 'meta-externalagent', 'Diffbot', 'cohere-ai'];

async function robos(base) {
  const r = await req(`${base}/robots.txt`);
  const txt = r.status === 200 ? r.body : '';
  const grupos = [];
  let atual = null;
  for (const linha of txt.split('\n')) {
    const [k, ...v] = linha.split(':');
    const chave = (k ?? '').trim().toLowerCase();
    const valor = v.join(':').trim();
    if (chave === 'user-agent') {
      if (!atual || atual.regras.length) grupos.push((atual = { agentes: [], regras: [] }));
      atual.agentes.push(valor.toLowerCase());
    } else if (atual && (chave === 'disallow' || chave === 'allow')) atual.regras.push(`${chave}:${valor}`);
  }
  const liberados = ROBOS_IA.filter((b) => !grupos.some((g) => g.agentes.includes(b.toLowerCase()) && g.regras.includes('disallow:/')));
  if (liberados.length)
    add('medio', `robots.txt não barra ${liberados.length} robôs de IA`, `site ${base}/robots.txt`, `Liberados: ${liberados.join(', ')}. Robots é só um pedido; robô malicioso ignora, mas os grandes respeitam.`, 'Adicionar regra disallow "/" para esses user-agents no robots.ts e bloquear na Cloudflare (AI Scrapers and Crawlers)');

  const normal = await req(base, { semCorpo: true });
  const testes = ['GPTBot/1.2', 'ClaudeBot/1.0', 'Bytespider', 'python-requests/2.32', 'curl/8.7.1', 'Go-http-client/1.1', 'Mozilla/5.0 HeadlessChrome/131.0'];
  const passaram = [];
  await emLotes(testes, 3, async (ua) => {
    const x = await req(base, { headers: { 'user-agent': ua }, semCorpo: true });
    if (x.status === normal.status && x.status < 400) passaram.push(ua.includes('Headless') ? 'HeadlessChrome' : ua.split('/')[0]);
  });
  info.robosQuePassaram = passaram;
  if (passaram.length === testes.length)
    add('medio', 'Nenhum robô ou ferramenta automatizada é barrado na borda', `site ${base}`, `Responderam igual a um navegador: ${passaram.join(', ')}.`, 'Cloudflare: Bot Fight Mode + bloquear AI Scrapers; regra WAF para user-agent vazio ou de biblioteca');
  else if (passaram.length) add('baixo', `Parte dos robôs passa na borda: ${passaram.join(', ')}`, `site ${base}`, '', 'Revisar regras de bot na Cloudflare');

  const sec = await req(`${base}/.well-known/security.txt`);
  if (sec.status !== 200 || !/Contact:/i.test(sec.body))
    add('baixo', 'Sem security.txt', `site ${base}/.well-known/security.txt`, 'Quem achar uma falha não tem canal para avisar.', 'Publicar security.txt com Contact e Expires');
}

async function limiteLogin() {
  const url = API + ROTA_LOGIN;
  const tentativas = 25;
  const status = [];
  for (let i = 0; i < tentativas; i++) {
    const corpo = { [CAMPO_USUARIO]: `alberi-guard-${aleatorio()}@example.com`, [CAMPO_SENHA]: `Ag-${aleatorio()}-x9` };
    const r = await req(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(corpo), semCorpo: true });
    status.push(r.status);
    if (r.status === 429) break;
  }
  info.login = status;
  if (status.every((s) => s === 404 || s === 405 || s === 0)) {
    avisos.push(`rota de login ${ROTA_LOGIN} não respondeu (${[...new Set(status)].join(',')}); teste de força bruta não valeu`);
    return;
  }
  const barrou = status.indexOf(429);
  if (barrou === -1)
    add('alto', 'Login aceita força bruta', `api POST ${url}`, `${status.length} tentativas seguidas com e-mails diferentes, nenhuma barrada (status ${[...new Set(status)].join(', ')}). Um robô testa milhares de senhas por hora.`, 'Limite por IP e por conta (ex.: 10/min) com 429, mais atraso progressivo e captcha depois de N falhas');
  else info.loginBarradoNa = barrou + 1;
}

async function limiteGeral(base, nome) {
  const total = 250;
  const status = await emLotes(Array.from({ length: total }), 20, () => req(`${base}/alberi-guard-${aleatorio()}`, { semCorpo: true }).then((r) => r.status));
  const barrados = status.filter((s) => s === 429 || s === 403 || s === 503).length;
  info[`enxurrada_${nome}`] = { total, barrados };
  if (!barrados)
    add('medio', 'Sem limite global de requisições', `${nome} ${base}`, `${total} requisições em rajada (20 simultâneas), nenhuma barrada. Robô de raspagem ou de ataque por esforço roda à vontade.`, 'Limite global por IP (ThrottlerModule ou nginx limit_req) e rate limiting na Cloudflare');
}

async function rotasSemToken(base, spec) {
  const rotas = existsSync(join(raiz, 'nest-cli.json')) || existsSync(join(raiz, 'src/main.ts')) ? rotasNest(raiz) : [];
  info.rotasNoCodigo = rotas.length;
  const abertas = rotas.filter((r) => r.publica && !r.guardPropria);
  info.rotasPublicas = abertas.map((r) => `${r.metodo} ${r.caminho}`);
  if (abertas.length)
    add('baixo', `${abertas.length} rotas sem autenticação no código`, 'código', abertas.map((r) => `${r.metodo} ${r.caminho}`).join(', ').slice(0, 1500), 'Conferir se cada uma deveria mesmo ser pública e se tem limite');

  const alvos = new Map();
  for (const r of rotas) if (r.metodo === 'GET' && (!r.publica || r.guardPropria)) alvos.set(r.caminho, `${r.arquivo}:${r.linha}`);
  // Rotas que um atacante descobre pelo Swagger exposto e que não existem no código também entram.
  const noCodigo = new Set(rotas.map((r) => r.caminho));
  for (const [p, ops] of Object.entries(spec?.paths ?? {})) {
    const c = p.replace(/\{(\w+)\}/g, ':$1');
    if (ops.get && !noCodigo.has(c)) alvos.set(c, 'swagger');
  }
  const lista = [...alvos.entries()].slice(0, 600);
  if (!lista.length) return;
  const res = await emLotes(lista, 6, async ([caminho, origem]) => {
    const url = base + caminho.replace(/:\w+\??/g, '1');
    const r = await req(url, { timeout: 20000 });
    return { caminho, origem, status: r.status, tamanho: r.body.length };
  });
  const cont = {};
  for (const x of res) cont[x.status] = (cont[x.status] ?? 0) + 1;
  info.rotasTestadas = { total: res.length, status: cont };
  if ((cont[404] ?? 0) > res.length * 0.8) {
    avisos.push(`${cont[404]} de ${res.length} rotas deram 404: api_url provavelmente errada (${base})`);
    return;
  }
  for (const x of res.filter((x) => x.status >= 200 && x.status < 300))
    add('critico', `Rota protegida respondeu sem token: GET ${x.caminho}`, x.origem, `Status ${x.status}, ${x.tamanho} bytes, chamada sem nenhuma credencial.`, 'Conferir guard da rota; ela deveria responder 401');
  const erros = res.filter((x) => x.status >= 500);
  if (erros.length)
    add('medio', `${erros.length} rotas dão erro 500 sem token`, 'api', erros.slice(0, 15).map((x) => x.caminho).join(', '), 'Erro antes da autenticação pode vazar detalhe interno e indica rota sem guard na ordem certa');
}

async function cors(base) {
  const evil = 'https://ataque.alberi-guard.example';
  const r = await req(base + '/', { headers: { origin: evil }, semCorpo: true });
  const acao = r.headers.get('access-control-allow-origin');
  const cred = r.headers.get('access-control-allow-credentials') === 'true';
  if (acao === evil && cred) add('alto', 'CORS aceita qualquer origem com credenciais', `api ${base}`, 'Um site malicioso consegue ler respostas da API com a sessão da vítima.', 'Lista fixa de origens no enableCors');
  else if (acao === evil || (acao === '*' && cred)) add('medio', 'CORS reflete qualquer origem', `api ${base}`, '', 'Lista fixa de origens');
}

async function errosVerbosos(base) {
  const testes = [`/alberi-guard/1'"`, `/alberi-guard?id=1' OR '1'='1`, `/%00`, `/..%2f..%2fetc%2fpasswd`];
  for (const t of testes) {
    const r = await req(base + t);
    if (/(at \w+[\w.<>]* \(|QueryFailedError|ER_[A-Z_]{5,}|SQLSTATE|node_modules\/|\/home\/\w+\/|TypeORMError|stack":)/.test(r.body))
      add('medio', 'Erro devolve detalhe interno (stack, SQL ou caminho)', `api ${base}${t}`, r.body.slice(0, 200).replace(/\s+/g, ' '), 'Filtro global de exceção devolvendo só mensagem genérica em produção');
    if (/root:x:0:0/.test(r.body)) add('critico', 'Path traversal: /etc/passwd lido', `api ${base}${t}`, '', 'Normalizar caminho e servir só de pasta fixa');
  }
}

function certificado(host) {
  return new Promise((res) => {
    const s = tls.connect({ host, port: 443, servername: host, timeout: 10000 }, () => {
      const c = s.getPeerCertificate();
      res({ validoAte: c.valid_to, protocolo: s.getProtocol() });
      s.end();
    });
    s.on('error', (e) => res({ erro: e.code }));
    s.on('timeout', () => {
      s.destroy();
      res({ erro: 'timeout' });
    });
  });
}

async function transporte(base, nome) {
  const u = new URL(base);
  if (u.protocol !== 'https:') {
    add('alto', 'Sem HTTPS', `${nome} ${base}`, '', 'Servir só por HTTPS');
    return;
  }
  const c = await certificado(u.hostname);
  if (c.erro) avisos.push(`TLS de ${u.hostname}: ${c.erro}`);
  else {
    const dias = Math.floor((new Date(c.validoAte) - Date.now()) / 86400000);
    info[`tls_${nome}`] = { dias, protocolo: c.protocolo };
    if (dias < 20) add('medio', `Certificado vence em ${dias} dias`, `${nome} ${u.hostname}`, '', 'Conferir renovação automática');
    if (/TLSv1(\.1)?$/.test(c.protocolo ?? '')) add('medio', `TLS antigo: ${c.protocolo}`, `${nome} ${u.hostname}`, '', 'Mínimo TLS 1.2');
  }
  const h = await req(`http://${u.host}/`, { semCorpo: true });
  if (h.status === 200) add('medio', 'HTTP não redireciona para HTTPS', `${nome} http://${u.host}`, '', 'Redirecionar 301 para https');
}

function httpCru(ip, porta, host) {
  return new Promise((res) => {
    const r = http.request({ host: ip, port: porta, path: '/', headers: { host, 'user-agent': UA, ...MARCA }, timeout: 8000 }, (x) => {
      let n = 0;
      x.on('data', (d) => (n += d.length));
      x.on('end', () => res({ status: x.statusCode, tamanho: n }));
    });
    r.on('error', (e) => res({ erro: e.code }));
    r.on('timeout', () => {
      r.destroy();
      res({ erro: 'timeout' });
    });
    r.end();
  });
}

const PORTAS = {
  3306: ['critico', 'MySQL'], 5432: ['critico', 'PostgreSQL'], 6379: ['critico', 'Redis'], 27017: ['critico', 'MongoDB'],
  9200: ['critico', 'Elasticsearch'], 11211: ['critico', 'Memcached'], 2375: ['critico', 'API do Docker sem TLS'], 2376: ['alto', 'API do Docker'],
  5984: ['critico', 'CouchDB'], 9000: ['alto', 'painel (Portainer/MinIO)'], 9443: ['alto', 'Portainer'], 3000: ['alto', 'Grafana ou app Node'],
  9090: ['alto', 'Prometheus'], 3100: ['alto', 'Loki'], 5601: ['alto', 'Kibana'], 15672: ['alto', 'RabbitMQ'], 8080: ['medio', 'HTTP alternativo'],
  8081: ['medio', 'HTTP alternativo'], 21: ['alto', 'FTP'], 23: ['critico', 'Telnet'], 3389: ['alto', 'RDP'], 5900: ['alto', 'VNC'], 25: ['baixo', 'SMTP'],
};

async function portas() {
  const arq = join(saida, 'nmap.txt');
  if (!existsSync(arq)) return;
  const txt = readFileSync(arq, 'utf8');
  const abertas = [...txt.matchAll(/(\d+)\/open\/tcp\/\/([^/]*)\//g)].map((m) => ({ porta: Number(m[1]), servico: m[2] }));
  info.portasAbertas = abertas.map((a) => `${a.porta}/${a.servico}`);
  for (const a of abertas) {
    if ([80, 443, 22].includes(a.porta)) continue;
    const [sev, nome] = PORTAS[a.porta] ?? ['medio', a.servico || 'serviço'];
    add(sev, `Porta ${a.porta} aberta para a internet (${nome})`, `servidor:${a.porta}`, 'Qualquer robô na internet tenta força bruta ou exploit direto nessa porta, sem passar pela Cloudflare nem pelo nginx.', 'Publicar só em 127.0.0.1 no docker-compose ("127.0.0.1:porta:porta") e fechar no firewall; o Docker ignora o ufw');
  }
  const ssh = existsSync(join(saida, 'ssh.txt')) ? readFileSync(join(saida, 'ssh.txt'), 'utf8') : '';
  if (/password/i.test(ssh) && /ssh-auth-methods/.test(ssh))
    add('alto', 'SSH aceita login por senha', 'servidor:22', 'Alvo clássico de força bruta automatizada.', 'PasswordAuthentication no e PermitRootLogin prohibit-password no sshd_config; fail2ban');
  if (SITE && abertas.some((a) => a.porta === 80)) {
    const host = new URL(SITE).host;
    const r = await httpCru(HOST, 80, host);
    if (r.status && r.status < 400 && r.tamanho > 500)
      add('medio', 'Servidor de origem responde direto, sem passar pela Cloudflare', `servidor:80 Host ${host}`, 'Quem descobre o IP contorna o WAF e o bloqueio de robôs.', 'Aceitar 80/443 só dos IPs da Cloudflare (ou Cloudflare Tunnel)');
  }
}

async function armadilhas(base) {
  if (!TOKEN_GUARD) {
    avisos.push('ALBERI_GUARD_TOKEN ausente: não deu para conferir as armadilhas (e, se existirem, o scanner pode ser bloqueado por elas)');
    return;
  }
  const testes = ['/.env', '/wp-login.php', '/acesso-interno'];
  const armadas = [];
  for (const t of testes) {
    const r = await req(base + t, { semCorpo: true });
    if (r.headers.get('x-alberi-guard-armadilha')) armadas.push(t);
  }
  info.armadilhas = armadas;
  if (!armadas.length)
    add('medio', 'Sem armadilhas para robôs', `site ${base}`, 'Um robô ou IA faz o reconhecimento inteiro (/.env, /wp-login.php, links escondidos) sem ser bloqueado nem gerar aviso.', 'Instalar o kit armadilhas/ do alberi-guard no proxy.ts do Next ou no main.ts do Nest');
  else if (armadas.length < testes.length)
    add('baixo', `Armadilhas parciais: só ${armadas.join(', ')}`, `site ${base}`, '', 'Conferir a lista de caminhos do kit');
}

async function main() {
  if (SITE) await armadilhas(SITE);
  if (SITE) {
    await transporte(SITE, 'site');
    await arquivosExpostos(SITE, 'site');
    await bundle(SITE);
    await robos(SITE);
  }
  let spec = null;
  if (API) {
    const r = await req(API + '/', { semCorpo: true });
    cabecalhos(r, 'api', false);
    if (!SITE || new URL(API).host !== new URL(SITE).host) {
      await transporte(API, 'api');
      await arquivosExpostos(API, 'api');
    }
    spec = await documentacao(API, 'api');
    await rotasSemToken(API, spec);
    await cors(API);
    await errosVerbosos(API);
  }
  if (ATIVOS) {
    if (API && ROTA_LOGIN) await limiteLogin();
    await dormir(2000);
    if (API) await limiteGeral(API, 'api');
    else if (SITE) await limiteGeral(SITE, 'site');
  } else avisos.push('testes ativos (força bruta e enxurrada) desligados');
  if (HOST) await portas();

  writeFileSync(join(saida, 'ataque.json'), JSON.stringify({ achados, avisos, info: JSON.parse(mascarar(JSON.stringify(info))) }, null, 2));
  console.log(`ataque: ${achados.length} achados, ${avisos.length} avisos`);
}

main().catch((e) => {
  writeFileSync(join(saida, 'ataque.json'), JSON.stringify({ achados, avisos: [...avisos, `ataque interrompido: ${e.message}`], info }, null, 2));
  console.error(e);
});
