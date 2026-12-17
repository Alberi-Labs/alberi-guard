import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';

export const NIVEIS = ['critico', 'alto', 'medio', 'baixo'];

function cvss(v) {
  const n = Number(v);
  if (Number.isNaN(n)) return null;
  return n >= 9 ? 'critico' : n >= 7 ? 'alto' : n >= 4 ? 'medio' : 'baixo';
}

// Normaliza a saída de todas as ferramentas, menos o agente.
export function coletar(dir) {
  const achados = [];
  const avisos = [];

  const ler = (nome, obrigatorio = true) => {
    const caminho = join(dir, nome);
    if (!existsSync(caminho)) {
      if (obrigatorio) avisos.push(`${nome} não foi gerado`);
      return null;
    }
    try {
      return JSON.parse(readFileSync(caminho, 'utf8'));
    } catch (e) {
      avisos.push(`${nome} ilegível: ${e.message}`);
      return null;
    }
  };
  const add = (fonte, severidade, titulo, local, detalhe = '', correcao = '') =>
    achados.push({ id: achados.length + 1, fonte, severidade: NIVEIS.includes(severidade) ? severidade : 'baixo', titulo, local, detalhe, correcao });

  const gitleaks = ler('gitleaks.json');
  if (Array.isArray(gitleaks))
    for (const g of gitleaks)
      add('gitleaks', 'critico', `Segredo no histórico: ${g.Description ?? g.RuleID}`, `${g.File}:${g.StartLine} (commit ${String(g.Commit ?? '').slice(0, 7)})`, `Regra ${g.RuleID}. Fingerprint ${g.Fingerprint ?? ''}`, 'Revogar e trocar o segredo; se for falso positivo, registrar o fingerprint no .gitleaksignore');

  const vistos = new Map();
  const marcar = (pacote, ids) => {
    const s = vistos.get(pacote) ?? new Set();
    ids.filter(Boolean).forEach((i) => s.add(i));
    vistos.set(pacote, s);
  };
  const trivy = ler('trivy.json');
  if (trivy?.Results) {
    const mapa = { CRITICAL: 'critico', HIGH: 'alto', MEDIUM: 'medio', LOW: 'baixo' };
    for (const r of trivy.Results) {
      for (const v of r.Vulnerabilities ?? []) {
        const pacote = `${v.PkgName}@${v.InstalledVersion}`;
        if (vistos.get(pacote)?.has(v.VulnerabilityID)) continue;
        marcar(pacote, [v.VulnerabilityID, ...(v.VendorIDs ?? [])]);
        add('trivy', mapa[v.Severity], `${v.VulnerabilityID} em ${pacote}`, r.Target, v.Title ?? '', v.FixedVersion ? `Atualizar para ${v.FixedVersion}` : 'Sem versão corrigida ainda');
      }
      for (const m of r.Misconfigurations ?? []) {
        if (m.Status && m.Status !== 'FAIL') continue;
        const linha = m.CauseMetadata?.StartLine;
        add('trivy', mapa[m.Severity], `${m.ID ?? m.AVDID}: ${m.Title}`, linha ? `${r.Target}:${linha}` : r.Target, m.Message ?? '', m.Resolution ?? '');
      }
    }
  }

  const osv = ler('osv.json', false);
  for (const r of osv?.results ?? []) {
    for (const p of r.packages ?? []) {
      const pacote = `${p.package?.name}@${p.package?.version}`;
      for (const v of p.vulnerabilities ?? []) {
        const ids = [v.id, ...(v.aliases ?? [])];
        const malicioso = String(v.id).startsWith('MAL-');
        if (!malicioso && ids.some((i) => vistos.get(pacote)?.has(i))) continue;
        marcar(pacote, ids);
        const grupo = (p.groups ?? []).find((g) => g.ids?.includes(v.id));
        const sev = malicioso ? 'critico' : ({ CRITICAL: 'critico', HIGH: 'alto', MODERATE: 'medio', MEDIUM: 'medio', LOW: 'baixo' }[v.database_specific?.severity] ?? cvss(grupo?.max_severity) ?? 'medio');
        add('osv', sev, malicioso ? `PACOTE MALICIOSO ${pacote} (${v.id})` : `${v.id} em ${pacote}`, r.source?.path ?? '', v.summary ?? '', malicioso ? 'Remover já, trocar todos os segredos da máquina e do CI que instalou' : 'Atualizar o pacote');
      }
    }
  }

  const semgrep = ler('semgrep.json');
  if (semgrep?.results) {
    const mapa = { CRITICAL: 'critico', ERROR: 'alto', HIGH: 'alto', WARNING: 'medio', MEDIUM: 'medio', INFO: 'baixo', LOW: 'baixo' };
    for (const s of semgrep.results) add('semgrep', mapa[s.extra?.severity], s.check_id.split('.').pop(), `${s.path}:${s.start?.line}`, s.extra?.message ?? '');
    if (semgrep.errors?.length) avisos.push(`semgrep teve ${semgrep.errors.length} erro(s) de análise`);
  }

  const opcionais = new Set(['logado.json', 'vigia.json']);
  for (const [arq, fonte] of [['config.json', 'configuração'], ['ataque.json', 'ataque'], ['logado.json', 'logado'], ['vigia.json', 'vigia']]) {
    const d = ler(arq, !opcionais.has(arq));
    for (const a of d?.achados ?? []) add(fonte, a.severidade, a.titulo, a.local, a.detalhe, a.correcao);
    for (const a of d?.avisos ?? []) avisos.push(`${fonte}: ${a}`);
  }

  const info = {};
  for (const arq of ['ataque.json', 'logado.json', 'vigia.json']) Object.assign(info, ler(arq, false)?.info ?? {});
  return { achados, avisos, info };
}

// Lê a resposta do agente: achados próprios e falsos positivos apontados nas ferramentas.
export function lerAgente(dir) {
  const caminho = join(dir, 'ia.json');
  if (!existsSync(caminho)) return { aviso: 'ia.json não foi gerado' };
  let ia;
  try {
    ia = JSON.parse(readFileSync(caminho, 'utf8'));
  } catch (e) {
    return { aviso: `ia.json ilegível: ${e.message}` };
  }
  if (ia.pulado) return { aviso: 'agente IA pulado: ANTHROPIC_API_KEY não configurada' };
  const custo = typeof ia.total_cost_usd === 'number' ? ia.total_cost_usd : null;
  const texto = String(ia.result ?? '');
  const bloco = texto.match(/```json\s*([\s\S]*?)```/)?.[1] ?? texto;
  try {
    const r = JSON.parse(bloco.trim());
    const achados = Array.isArray(r) ? r : (r.achados ?? []);
    const falsos = Array.isArray(r) ? [] : (r.falsos_positivos ?? []);
    return { custo, achados, falsos, turnos: ia.num_turns };
  } catch (e) {
    return { custo, aviso: `agente IA sem resultado aproveitável (${ia.subtype ?? ia.erro ?? e.message})` };
  }
}
