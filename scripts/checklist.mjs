// Checagem de configuração: o que deixa a porta aberta para força bruta, robôs, acesso remoto e vazamento.
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, relative, basename } from 'node:path';
import { execSync } from 'node:child_process';
import { arquivos, rotasNest } from './rotas.mjs';

const saida = process.argv[2] ?? 'gg';
const raiz = process.argv[3] ?? '.';
const achados = [];
const avisos = [];

const add = (severidade, titulo, local, detalhe = '', correcao = '') => achados.push({ severidade, titulo, local, detalhe, correcao });
const ler = (p) => (existsSync(join(raiz, p)) ? readFileSync(join(raiz, p), 'utf8') : '');
const rel = (p) => relative(raiz, p);
const pkg = (() => {
  try {
    return JSON.parse(ler('package.json') || '{}');
  } catch {
    return {};
  }
})();
const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
const fontes = arquivos(raiz, (p) => /\.(ts|tsx|js|jsx|mjs)$/.test(p) && !/\.(spec|test)\./.test(p));
const textoDe = new Map(fontes.map((f) => [f, readFileSync(f, 'utf8')]));
const algum = (re) => [...textoDe.entries()].find(([, t]) => re.test(t));

// Arquivos de ambiente versionados
let rastreados = [];
try {
  rastreados = execSync('git ls-files', { cwd: raiz, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).split('\n').filter(Boolean);
} catch {
  avisos.push('git ls-files falhou');
}
for (const f of rastreados) {
  const nome = basename(f);
  if (/^\.env(\..+)?$/.test(nome) && !/\.(example|sample|template|dist)$/.test(nome))
    add('critico', `Arquivo de ambiente no repositório: ${f}`, f, 'Qualquer pessoa com acesso ao repositório, ou a um vazamento dele, tem as senhas.', 'git rm --cached, trocar todos os segredos e incluir no .gitignore');
  if (/\.(pem|key|p12|pfx|jks|keystore)$/.test(nome) || /^id_(rsa|ed25519|ecdsa)$/.test(nome))
    add('critico', `Chave ou certificado privado no repositório: ${f}`, f, '', 'Tirar do git, revogar e guardar como secret');
  if (/\.(sql|dump|bak)$/.test(nome)) {
    const inserts = /dump|backup|bkp/i.test(nome) ? Infinity : (ler(f).match(/INSERT INTO/gi) ?? []).length;
    if (inserts > 20) add('alto', `Dump ou backup no repositório: ${f}`, f, 'Pode conter dados de clientes.', 'Tirar do git e do histórico');
  }
}
for (const ex of rastreados.filter((f) => /\.env\.(example|sample|template)$/.test(f))) {
  for (const [i, linha] of ler(ex).split('\n').entries()) {
    const v = linha.split('=').slice(1).join('=').replace(/\s+#.*$/, '').trim().replace(/^["']|["']$/g, '');
    if (/(SECRET|PASSWORD|SENHA|TOKEN|KEY)/i.test(linha.split('=')[0]) && v.length >= 20 && !/\s/.test(v) && !/(xxx|changeme|seu|your|example|aqui|<|\*)/i.test(v))
      add('alto', 'Valor com cara de segredo real no .env de exemplo', `${ex}:${i + 1}`, linha.split('=')[0], 'Trocar por valor fictício e revogar se for real');
  }
}
if (existsSync(join(raiz, 'Dockerfile')) && !/\.env/.test(ler('.dockerignore')) && /COPY\s+\.\s/.test(ler('Dockerfile')))
  add('alto', '.env pode ir para dentro da imagem Docker', 'Dockerfile', 'COPY . . sem .env no .dockerignore.', 'Adicionar .env* ao .dockerignore');
if (/^\s*(ENV|ARG)\s+\w*(SECRET|PASSWORD|SENHA|TOKEN|API_KEY)\w*[\s=]+\S{6,}/im.test(ler('Dockerfile')))
  add('alto', 'Segredo fixo no Dockerfile', 'Dockerfile', 'Fica gravado nas camadas da imagem.', 'Passar por env_file em tempo de execução');

// Portas publicadas no docker-compose (o Docker ignora o ufw)
const BANCO = new Set([3306, 5432, 6379, 27017, 9200, 11211, 5984]);
for (const c of arquivos(raiz, (p) => /(docker-)?compose[^/]*\.ya?ml$/.test(basename(p)))) {
  const linhas = readFileSync(c, 'utf8').split('\n');
  let emPortas = false;
  for (const [i, l] of linhas.entries()) {
    if (/^\s*ports:\s*$/.test(l)) {
      emPortas = true;
      continue;
    }
    if (emPortas && !/^\s*-/.test(l)) emPortas = false;
    const m = emPortas && l.match(/-\s*["']?(?:([\d.]+):)?(\d+):(\d+)/);
    if (!m) continue;
    const [, ip, externa, interna] = m;
    if (ip && ip !== '0.0.0.0') continue;
    const banco = BANCO.has(Number(interna));
    add(banco ? 'critico' : 'alto', `Porta ${externa} publicada em todas as interfaces${banco ? ' (banco de dados)' : ''}`, `${rel(c)}:${i + 1}`, 'O Docker abre a porta direto no iptables, por cima do ufw: fica acessível pela internet e contorna Cloudflare e nginx.', `Usar "127.0.0.1:${externa}:${interna}"`);
  }
}

const ehNest = Boolean(deps['@nestjs/core']);
const ehNext = Boolean(deps.next);
const ehExpo = Boolean(deps.expo);

if (ehNest) {
  const main = ler('src/main.ts');
  const appModule = ler('src/app.module.ts');
  const limiteGlobal =
    /ThrottlerGuard/.test(appModule) ||
    (/ThrottlerModule\.forRoot/.test(appModule) && /provide:\s*APP_GUARD,\s*useClass:\s*\w*Throttler\w*/.test(appModule)) || /express-rate-limit|rateLimit\(|app\.use\(\s*limite\w*/i.test(main) || algum(/provide:\s*APP_GUARD,\s*useClass:\s*ThrottlerGuard/);
  if (!limiteGlobal) {
    const parcial = algum(/@(Throttle|Limite|RateLimit)\(/);
    add(
      parcial ? 'medio' : 'alto',
      parcial ? 'Limite de requisições só nas rotas marcadas' : 'API sem limite de requisições',
      'src/app.module.ts',
      parcial
        ? 'Rotas sem a marcação aceitam rajadas ilimitadas: raspagem em massa, enumeração de ids e ataque por esforço.'
        : 'Nenhum limite contra força bruta, raspagem ou ataque por esforço.',
      'ThrottlerModule com limite global por IP (ex.: 120/min) e limites menores em login, recuperação de senha e códigos',
    );
  }
  if (!deps.helmet && !/helmet/.test(main))
    add('medio', 'API sem helmet', 'src/main.ts', 'Faltam cabeçalhos de segurança e o X-Powered-By fica exposto.', 'app.use(helmet())');
  const iSw = main.indexOf('SwaggerModule.setup');
  if (iSw >= 0 && !/(NODE_ENV|production|SWAGGER)/.test(main.slice(Math.max(0, iSw - 400), iSw)))
    add('alto', 'Swagger ligado em produção', 'src/main.ts', 'Mapa de todas as rotas, parâmetros e formatos aberto para qualquer robô.', "if (process.env.NODE_ENV !== 'production') antes do SwaggerModule.setup, ou proteger com basic auth");
  if (/ValidationPipe\(/.test(main) && !/whitelist:\s*true/.test(main))
    add('medio', 'ValidationPipe sem whitelist', 'src/main.ts', 'Campos extras no corpo chegam ao service (mass assignment).', 'whitelist: true, forbidNonWhitelisted: true');
  const limiteCorpo = main.match(/limit:\s*['"](\d+)\s*mb['"]/i);
  if (limiteCorpo && Number(limiteCorpo[1]) > 20)
    add('baixo', `Corpo de requisição aceita até ${limiteCorpo[1]} MB`, 'src/main.ts', 'Facilita esgotar memória com poucas requisições.', 'Limite alto só nas rotas de upload');
  const exp = algum(/expiresIn:\s*['"`]?(\d+)\s*([dhmsy])/);
  if (exp) {
    const [, n, u] = exp[1].match(/expiresIn:\s*['"`]?(\d+)\s*([dhmsy])/);
    const horas = Number(n) * { s: 1 / 3600, m: 1 / 60, h: 1, d: 24, y: 8760 }[u];
    if (horas > 24 * 7) add('medio', `Token JWT vale ${n}${u}`, rel(exp[0]), 'Token roubado continua valendo por muito tempo.', 'Token curto (horas) com refresh token revogável');
  } else if (algum(/JwtModule\.register/)) add('medio', 'JWT sem expiração encontrada', 'código', '', "signOptions: { expiresIn: '8h' }");
  const fraco = algum(/secret:\s*['"`][^'"`]{1,24}['"`]/);
  if (fraco) add('critico', 'Segredo do JWT fixo e curto no código', rel(fraco[0]), '', 'Ler de variável de ambiente com 64+ caracteres aleatórios');

  const rotas = rotasNest(raiz);
  const abertasEscrita = rotas.filter((r) => r.publica && !r.guardPropria && r.metodo !== 'GET');
  const comLimite = new Set(abertasEscrita.filter((r) => r.decoradores.some((d) => /^@(Throttle|Limite|RateLimit)\(/.test(d))));
  const semLimite = abertasEscrita.filter((r) => !comLimite.has(r) && !/webhook/i.test(r.caminho));
  if (semLimite.length)
    add('alto', `${semLimite.length} rotas públicas de escrita sem limite de tentativas`, 'código', semLimite.map((r) => `${r.metodo} ${r.caminho} (${r.arquivo}:${r.linha})`).join(', '), 'Limite por IP nessas rotas: são as preferidas de força bruta e spam');
  // Rotas que disparam envio pago ou IA: um robô em loop vira conta alta ou spam.
  const CUSTO = new Set(['chat', 'ia', 'ai', 'assistente', 'gpt', 'claude', 'codigo', 'code', 'otp', 'sms', 'forgot', 'esqueci', 'recuperar', 'reset', 'convite', 'invite', 'whatsapp', 'email', 'enviar', 'send', 'notificar', 'pairing']);
  const temCusto = (c) => c.toLowerCase().split(/[/-]/).some((t) => CUSTO.has(t));
  const custoSemLimite = rotas.filter(
    (r) => r.metodo !== 'GET' && temCusto(r.caminho) && !/webhook/i.test(r.caminho) && !r.decoradores.some((d) => /^@(Throttle|Limite|RateLimit)\(/.test(d)),
  );
  if (custoSemLimite.length)
    add(
      custoSemLimite.some((r) => r.publica) ? 'alto' : 'medio',
      `${custoSemLimite.length} rotas que podem gerar custo sem limite de tentativas`,
      'código',
      custoSemLimite.map((r) => `${r.metodo} ${r.caminho}${r.publica ? ' (pública)' : ''} (${r.arquivo}:${r.linha})`).join(', ').slice(0, 1500),
      'Limite por usuário, por IP e por destinatário nas rotas que enviam WhatsApp, e-mail, SMS ou chamam IA',
    );

  for (const r of rotas.filter((x) => x.publica && /webhook/i.test(x.caminho))) {
    const t = textoDe.get(join(raiz, r.arquivo)) ?? '';
    const bloco = t.split('\n').slice(r.linha - 1, r.linha + 40).join('\n');
    if (!/(token|assinatura|signature|secret|segredo|hmac|headers\[|@Headers\()/i.test(bloco))
      add('alto', `Webhook sem validação aparente: ${r.metodo} ${r.caminho}`, `${r.arquivo}:${r.linha}`, 'Qualquer um pode simular um pagamento ou mensagem.', 'Validar token ou assinatura do provedor antes de processar');
  }
}

if (ehNext) {
  const conf = ler('next.config.ts') || ler('next.config.js') || ler('next.config.mjs');
  if (/productionBrowserSourceMaps:\s*true/.test(conf))
    add('alto', 'Source maps em produção', 'next.config', 'O código-fonte do front fica legível para qualquer um.', 'productionBrowserSourceMaps: false');
  if (!/poweredByHeader:\s*false/.test(conf)) add('baixo', 'Next envia X-Powered-By', 'next.config', '', 'poweredByHeader: false');
  const middleware = ler('src/middleware.ts') || ler('middleware.ts');
  const cab = conf + middleware;
  for (const [nome, sev] of [['Content-Security-Policy', 'medio'], ['Strict-Transport-Security', 'medio'], ['X-Frame-Options', 'medio'], ['X-Content-Type-Options', 'baixo'], ['Referrer-Policy', 'baixo']])
    if (!cab.includes(nome)) add(sev, `Front sem ${nome}`, 'next.config', '', 'Adicionar em headers() do next.config');
  if (/hostname:\s*['"]\*\*['"]/.test(conf) || /domains:\s*\[\s*['"]\*['"]/.test(conf))
    add('medio', 'Otimizador de imagem aceita qualquer host', 'next.config', 'Vira proxy aberto: robô usa o seu servidor para baixar e redimensionar imagens de qualquer lugar.', 'Listar só os hosts usados em images.remotePatterns');
  const robots = ler('src/app/robots.ts') || ler('app/robots.ts') || ler('public/robots.txt');
  if (!robots) add('medio', 'Sem robots', 'app/robots.ts', '', 'Criar robots.ts bloqueando robôs de IA e áreas internas');
  else if (!/GPTBot|ClaudeBot|CCBot/.test(robots))
    add('medio', 'robots não bloqueia robôs de IA', 'app/robots.ts', 'GPTBot, ClaudeBot, CCBot, PerplexityBot e afins podem ler e treinar com o conteúdo.', 'Regras disallow "/" por user-agent para os robôs de IA');
  const proxy = fontes.find((f) => /api\/proxy\/\[\.\.\.\w+\]\/route\.(ts|js)$/.test(f));
  if (proxy) {
    const t = textoDe.get(proxy);
    if (!/(permitid|allow|bloque|block|deny|negad|startsWith|api-json|swagger)/i.test(t))
      add('medio', 'Proxy da API repassa qualquer caminho', rel(proxy), 'Tudo que a API expõe, inclusive o Swagger, fica público pelo domínio do front.', 'Bloquear no proxy caminhos internos (api, api-json, docs, metrics)');
    if (!/redirect:\s*['"]manual['"]/.test(t))
      add('baixo', 'Proxy segue redirecionamentos do servidor', rel(proxy), 'Um redirect da API para outro host é buscado pelo servidor do front.', "fetch(..., { redirect: 'manual' })");
  }
  for (const [f, t] of textoDe)
    if (/['"]use client['"]/.test(t) && /localStorage\.setItem\(\s*['"][^'"]*(token|jwt|auth)/i.test(t))
      add('medio', 'Token guardado no localStorage', rel(f), 'Qualquer XSS lê e leva o token.', 'Cookie httpOnly');
}

if (ehExpo) {
  const eas = ler('eas.json');
  for (const [f, t] of textoDe)
    for (const m of t.matchAll(/process\.env\.(EXPO_PUBLIC_\w*(SECRET|TOKEN|PASSWORD|SENHA|PRIVATE|API_KEY)\w*)/g)) {
      const noBuild = eas.includes(m[1]);
      add(
        noBuild ? 'critico' : 'medio',
        `Segredo no app: ${m[1]}`,
        rel(f),
        noBuild
          ? 'Definido no eas.json: vai dentro do app publicado e é extraído em minutos.'
          : 'Não está no eas.json, mas um build local de loja leva junto se estiver no .env na hora do build.',
        'Mover a chamada para a API; segredo nunca em EXPO_PUBLIC',
      );
    }
}

// Armadilhas do alberi-guard (kit armadilhas/)
if (ehNest || ehNext) {
  const instalada = algum(/from ['"][^'"]*armadilha['"]/);
  if (!instalada)
    add('medio', 'Kit de armadilhas não instalado', ehNext ? 'src/proxy.ts' : 'src/main.ts', 'Robô ou IA faz reconhecimento (/.env, /wp-login.php, links escondidos) sem ser bloqueado nem gerar aviso.', 'Copiar armadilhas/ do alberi-guard e ligar no proxy.ts (Next) ou main.ts (Nest)');
}

// Cadeia de dependências
if (existsSync(join(raiz, 'package.json'))) {
  const lock = ['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb'].find((l) => existsSync(join(raiz, l)));
  if (!lock) add('alto', 'Sem lockfile', 'package.json', 'Cada instalação pode puxar uma versão nova, inclusive uma comprometida.', 'Commitar o package-lock.json e usar npm ci');
  for (const [nome, v] of Object.entries(deps))
    if (/^(git|github:|http)/.test(String(v)) || (String(v).includes('/') && !/^(npm:|file:|link:)/.test(String(v))))
      add('medio', `Dependência fora do npm: ${nome}`, 'package.json', String(v), 'Preferir versão publicada e fixada');
  for (const [nome, v] of Object.entries(deps)) if (v === '*' || v === 'latest') add('medio', `Dependência sem versão: ${nome}@${v}`, 'package.json', '', 'Fixar a versão');
  if (lock === 'package-lock.json') {
    try {
      const l = JSON.parse(ler(lock));
      const scripts = Object.entries(l.packages ?? {})
        .filter(([k, p]) => k && p.hasInstallScript && !p.dev)
        .map(([k]) => k.replace(/^.*node_modules\//, ''));
      if (scripts.length)
        add('baixo', `${scripts.length} dependências de produção rodam script na instalação`, lock, scripts.slice(0, 25).join(', '), 'É por onde pacote malicioso age; usar npm ci --ignore-scripts no build quando possível');
    } catch {
      avisos.push('package-lock.json ilegível');
    }
  }
}

// Workflows do GitHub
for (const w of arquivos(join(raiz, '.github/workflows'), (p) => /\.ya?ml$/.test(p))) {
  const t = readFileSync(w, 'utf8');
  if (/pull_request_target/.test(t) && /actions\/checkout/.test(t))
    add('alto', 'pull_request_target com checkout', rel(w), 'PR de fora roda código com acesso aos secrets.', 'Usar pull_request ou não fazer checkout do head');
  if (/echo\s+[^\n]*\$\{\{\s*secrets\./.test(t)) add('alto', 'Workflow imprime secret', rel(w), '', 'Nunca dar echo em secret');
}

writeFileSync(join(saida, 'config.json'), JSON.stringify({ achados, avisos }, null, 2));
console.log(`configuração: ${achados.length} achados`);
