import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join, relative } from 'node:path';

const IGNORAR = new Set(['node_modules', 'dist', '.next', '.git', '.alberi-guard', '.alberi-guard-entrada', '.claude', 'build', 'coverage', '.expo', 'graphify-out']);
const OAUTH = /google|facebook|apple|github|microsoft|oauth|AuthGuard\(\s*['"](?!jwt)/i;
const PUBLICO = /^@(Public|IsPublic|SkipAuth|AllowAnonymous)\(/;

export function arquivos(raiz, filtro) {
  const out = [];
  const andar = (d) => {
    let itens;
    try {
      itens = readdirSync(d, { withFileTypes: true });
    } catch {
      return;
    }
    for (const i of itens) {
      if (IGNORAR.has(i.name)) continue;
      const p = join(d, i.name);
      if (i.isDirectory()) andar(p);
      else if (filtro(p)) out.push(p);
    }
  };
  andar(raiz);
  return out;
}

const juntar = (...partes) =>
  '/' + partes.map((p) => (p ?? '').replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/');

function saldo(s) {
  let n = 0;
  for (const ch of s) {
    if (ch === '(') n++;
    else if (ch === ')') n--;
  }
  return n;
}

function prefixoGlobal(raiz) {
  for (const f of ['src/main.ts', 'main.ts']) {
    const p = join(raiz, f);
    if (!existsSync(p)) continue;
    const m = readFileSync(p, 'utf8').match(/setGlobalPrefix\(\s*['"`]([^'"`]+)['"`]/);
    if (m) return m[1];
  }
  return '';
}

export function rotasNest(raiz) {
  const prefixo = prefixoGlobal(raiz);
  const rotas = [];
  for (const f of arquivos(raiz, (p) => p.endsWith('.controller.ts'))) {
    const linhas = readFileSync(f, 'utf8').split('\n');
    let base = '';
    let classePublica = false;
    let classeGuard = '';
    let dentroClasse = false;
    let pend = [];
    for (let i = 0; i < linhas.length; i++) {
      const l = linhas[i].trim();
      if (l.startsWith('@')) {
        let dec = l;
        let prof = saldo(l);
        while (prof > 0 && i + 1 < linhas.length) {
          i++;
          dec += ' ' + linhas[i].trim();
          prof += saldo(linhas[i]);
        }
        pend.push(dec);
        continue;
      }
      if (/^export\s+(default\s+)?class\s/.test(l)) {
        const c = pend.find((d) => d.startsWith('@Controller'));
        const m = c?.match(/@Controller\(\s*(?:['"`]([^'"`]*)['"`]|\{[^}]*path:\s*['"`]([^'"`]*)['"`])?/);
        base = m?.[1] ?? m?.[2] ?? '';
        classePublica = pend.some((d) => PUBLICO.test(d));
        classeGuard = pend.filter((d) => d.startsWith('@UseGuards(')).join(' ');
        dentroClasse = true;
        pend = [];
        continue;
      }
      if (!l || l.startsWith('//') || l.startsWith('*') || l.startsWith('/*')) continue;
      if (pend.length) {
        const m = pend.map((d) => d.match(/^@(Get|Post|Put|Patch|Delete|All)\(\s*(?:['"`]([^'"`]*)['"`])?/)).find(Boolean);
        if (m && dentroClasse) {
          rotas.push({
            metodo: m[1].toUpperCase(),
            caminho: juntar(prefixo, base, m[2]),
            publica: classePublica || pend.some((d) => PUBLICO.test(d)),
            guards: [classeGuard, ...pend.filter((d) => d.startsWith('@UseGuards('))].join(' ').trim(),
            decoradores: [classeGuard, ...pend].filter(Boolean),
            arquivo: relative(raiz, f),
            get guardPropria() {
              return Boolean(this.guards) && !OAUTH.test(this.guards);
            },
            linha: i + 1,
          });
        }
        pend = [];
      }
    }
  }
  return rotas;
}
