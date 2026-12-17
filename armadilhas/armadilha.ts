// Kit de armadilhas do Alberi Guard: sem dependências, roda no Node (proxy.ts do Next 16 ou middleware do Nest).
import { timingSafeEqual } from 'node:crypto';

const CAMINHOS: readonly RegExp[] = [
  /^\/\.env/i,
  /^\/\.git(\/|$)/i,
  /^\/\.(aws|ssh|docker|vscode|idea|svn|hg|npmrc|htpasswd|htaccess)/i,
  /^\/\.DS_Store$/i,
  /^\/wp-(admin|login|content|includes|config)/i,
  /^\/xmlrpc\.php/i,
  /\.php$/i,
  /^\/(phpmyadmin|pma|myadmin|adminer|mysql)(\/|$)/i,
  /^\/(server-status|server-info)$/i,
  /^\/actuator(\/|$)/i,
  /^\/(cgi-bin|vendor\/phpunit|telescope|_profiler|elmah\.axd|solr|jenkins)(\/|$)/i,
  /^\/(backup|dump|db|database|site)[\w.-]*\.(sql|zip|tar|gz|tgz|bak|7z)$/i,
  /^\/(config|settings|secrets|credentials)\.(json|ya?ml|js|ini|txt)$/i,
  /^\/docker-compose[\w.-]*\.ya?ml$/i,
];

// Link invisível no HTML, proibido no robots: só robô que ignora o robots chega aqui.
export const LINK_ESCONDIDO = '/acesso-interno';

const BLOQUEIO_MS = 24 * 3600_000;
const AVISO_POR_IP_MS = 6 * 3600_000;
const BUSCADORES = /(Googlebot|bingbot|DuckDuckBot|Applebot|YandexBot)\//;
const bloqueados = new Map<string, number>();
const avisados = new Map<string, number>();

const env = (k: string): string => process.env[k] ?? '';
const livres = new Set(env('ALBERI_GUARD_IPS_LIVRES').split(',').map((s) => s.trim()).filter(Boolean));

export function ehArmadilha(caminho: string): boolean {
  if (caminho === LINK_ESCONDIDO || caminho.startsWith(`${LINK_ESCONDIDO}/`)) return true;
  return CAMINHOS.some((re) => re.test(caminho));
}

// x-real-ip vem do nginx e o último item do x-forwarded-for é o do proxy; o primeiro pode ser forjado pelo cliente.
export function ipDe(cabecalho: (nome: string) => string | null | undefined, remoto?: string | null): string {
  const bruto = cabecalho('x-real-ip') ?? cabecalho('cf-connecting-ip') ?? cabecalho('x-forwarded-for')?.split(',').pop() ?? remoto ?? '';
  return bruto.trim().replace(/^::ffff:/, '');
}

function interno(ip: string): boolean {
  return !ip || ip === '::1' || /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fc|fd)/i.test(ip);
}

export function scannerAutorizado(valor: string | null | undefined): boolean {
  const token = env('ALBERI_GUARD_TOKEN');
  if (!token || !valor) return false;
  const a = Buffer.from(valor);
  const b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

export function estaBloqueado(ip: string): boolean {
  const ate = bloqueados.get(ip);
  if (ate === undefined) return false;
  if (ate > Date.now()) return true;
  bloqueados.delete(ip);
  return false;
}

function expandirIpv6(ip: string): string[] {
  const [inicio = '', fim = ''] = ip.split('::');
  const a = inicio ? inicio.split(':') : [];
  const b = fim ? fim.split(':') : [];
  return [...a, ...Array<string>(8 - a.length - b.length).fill('0'), ...b];
}

// A lista da Cloudflare só aceita IPv6 como prefixo de até /64.
function paraCloudflare(ip: string): string {
  return ip.includes(':') ? `${expandirIpv6(ip).slice(0, 4).join(':')}::/64` : ip;
}

async function bloquearNaCloudflare(ip: string, motivo: string): Promise<boolean> {
  const token = env('ALBERI_GUARD_CF_TOKEN');
  const conta = env('ALBERI_GUARD_CF_CONTA');
  const lista = env('ALBERI_GUARD_CF_LISTA');
  if (!token || !conta || !lista) return false;
  try {
    const r = await fetch(`https://api.cloudflare.com/client/v4/accounts/${conta}/rules/lists/${lista}/items`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify([{ ip: paraCloudflare(ip), comment: motivo.slice(0, 500) }]),
      signal: AbortSignal.timeout(10000),
    });
    return r.ok;
  } catch {
    return false;
  }
}

async function avisar(texto: string): Promise<void> {
  const url = env('ALBERI_GUARD_AVISO_URL');
  const token = env('ALBERI_GUARD_AVISO_TOKEN');
  if (!url || !token) return;
  try {
    await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-aviso-token': token },
      body: JSON.stringify({ grupo: env('ALBERI_GUARD_AVISO_GRUPO') || 'status_labs', texto }),
      signal: AbortSignal.timeout(10000),
    });
  } catch {
    // Aviso é melhor esforço; o bloqueio já foi aplicado.
  }
}

export async function disparar(ip: string, caminho: string, userAgent: string): Promise<void> {
  if (interno(ip) || livres.has(ip)) return;
  if (caminho.startsWith(LINK_ESCONDIDO) && BUSCADORES.test(userAgent)) return;
  const jaBloqueado = estaBloqueado(ip);
  bloqueados.set(ip, Date.now() + BLOQUEIO_MS);
  if (jaBloqueado) return;
  const app = env('ALBERI_GUARD_APP') || 'app';
  const quando = new Date().toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' });
  const naCloudflare = await bloquearNaCloudflare(ip, `alberi-guard ${app} ${caminho} ${quando}`);
  const ultimo = avisados.get(ip) ?? 0;
  if (Date.now() - ultimo < AVISO_POR_IP_MS) return;
  avisados.set(ip, Date.now());
  await avisar(
    [
      `🪤 Armadilha (${app}): ${ip} tocou ${caminho.slice(0, 120)}`,
      `User-agent: ${userAgent.slice(0, 160) || 'vazio'}`,
      `Bloqueado por 24h no app${naCloudflare ? ' e na Cloudflare' : ''}. ${quando}`,
    ].join('\n'),
  );
}
