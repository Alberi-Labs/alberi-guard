import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { coletar, lerAgente, NIVEIS } from './coletar.mjs';

const dir = process.argv[2] ?? 'gg';
const ROTULO = { critico: '🔴 Crítico', alto: '🟠 Alto', medio: '🟡 Médio', baixo: '⚪ Baixo' };
const FONTES = ['gitleaks', 'trivy', 'osv', 'semgrep', 'configuração', 'ataque', 'logado', 'vigia', 'agente IA'];
const LIMITE_ISSUE = 60000;
const MAX_LINHAS_POR_NIVEL = 60;

const { achados: ferramentas, avisos, info } = coletar(dir);
const ia = lerAgente(dir);
if (ia.aviso) avisos.push(ia.aviso);

const descartados = new Map((ia.falsos ?? []).map((f) => [Number(f.id), String(f.motivo ?? '')]));
const achados = ferramentas.filter((a) => !descartados.has(a.id));
for (const a of ia.achados ?? []) {
  const nivel = String(a.severidade ?? '').toLowerCase();
  achados.push({
    fonte: 'agente IA',
    severidade: NIVEIS.includes(nivel) ? nivel : 'baixo',
    titulo: a.titulo ?? 'sem título',
    local: a.linha ? `${a.arquivo}:${a.linha}` : (a.arquivo ?? ''),
    detalhe: a.explicacao ?? '',
    correcao: a.correcao ?? '',
  });
}

const jobs = JSON.parse(process.env.GG_JOBS ?? '{}');
for (const [nome, j] of Object.entries(jobs))
  if (j.result && !['success', 'skipped'].includes(j.result)) avisos.push(`etapa ${nome} terminou como ${j.result}`);

const cel = (t) => String(t ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').slice(0, 300);
const conta = Object.fromEntries(NIVEIS.map((n) => [n, achados.filter((a) => a.severidade === n).length]));
const data = new Date().toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' });
const nota = Math.max(0, 100 - conta.critico * 25 - conta.alto * 8 - conta.medio * 2 - conta.baixo * 0.5);

let md = `# Alberi Guard: ${process.env.GG_REPO ?? ''}\n\n`;
md += `Varredura de ${data} (Brasília). [Execução completa](${process.env.GG_RUN_URL ?? '#'})\n\n`;
md += `**Nota de segurança: ${Math.round(nota)}/100**\n\n`;
md += `| Nível | Achados |\n|---|---|\n`;
for (const n of NIVEIS) md += `| ${ROTULO[n]} | ${conta[n]} |\n`;
md += `\n| Fonte | Achados |\n|---|---|\n`;
for (const f of FONTES) md += `| ${f} | ${achados.filter((a) => a.fonte === f).length} |\n`;

const fatos = [];
if (info.rotasTestadas) fatos.push(`${info.rotasTestadas.total} rotas protegidas chamadas sem token: ${Object.entries(info.rotasTestadas.status).map(([s, n]) => `${n}× ${s}`).join(', ')}`);
if (info.loginBarradoNa) fatos.push(`força bruta no login barrada na tentativa ${info.loginBarradoNa}`);
for (const [k, v] of Object.entries(info).filter(([k]) => k.startsWith('enxurrada_'))) fatos.push(`rajada de ${v.total} requisições na ${k.split('_')[1]}: ${v.barrados} barradas`);
if (info.robosQuePassaram) fatos.push(`robôs que passaram na borda: ${info.robosQuePassaram.join(', ') || 'nenhum'}`);
if (info.entreEmpresas) fatos.push(`acesso entre empresas: ${info.entreEmpresas.testados} rotas testadas, ${info.entreEmpresas.barrados} barradas, ${info.entreEmpresas.vazaram} vazaram`);
if (info.trocaPorCabecalho) fatos.push(`troca de empresa por cabeçalho: ${info.trocaPorCabecalho}`);
if (info.chatRajada) fatos.push(`chat com IA: ${info.chatRajada.includes(429) ? `limite na mensagem ${info.chatRajada.indexOf(429) + 1}` : 'sem limite'}`);
if (info.custo) for (const [r, st] of Object.entries(info.custo)) fatos.push(`rota de custo ${r}: ${st.includes(429) ? `barrada na chamada ${st.indexOf(429) + 1}` : 'sem limite'}`);
if (info.armadilhas) fatos.push(`armadilhas ativas: ${info.armadilhas.join(', ') || 'nenhuma'}`);
if (info.vigia) fatos.push(`logs da semana: ${info.vigia.linhas} requisições de ${info.vigia.ipsDistintos} IPs, ${info.vigia.status429} barradas por limite, ${info.vigia.status5xx} erros 5xx`);
if (info.portasAbertas) fatos.push(`portas abertas no servidor: ${info.portasAbertas.join(', ') || 'nenhuma'}`);
if (fatos.length) md += `\n**Testes contra o app no ar**\n${fatos.map((f) => `- ${f}`).join('\n')}\n`;
if (ia.custo != null) md += `\nCusto do agente IA nesta execução: US$ ${ia.custo.toFixed(2)} (${ia.turnos ?? '?'} turnos)\n`;
if (avisos.length) md += `\n**Avisos**\n${avisos.map((a) => `- ${a}`).join('\n')}\n`;

for (const n of NIVEIS) {
  const lista = achados.filter((a) => a.severidade === n);
  if (!lista.length) continue;
  const recolher = n === 'baixo' || n === 'medio';
  md += recolher ? `\n<details><summary>${ROTULO[n]} (${lista.length})</summary>\n\n` : `\n### ${ROTULO[n]} (${lista.length})\n\n`;
  md += `| Fonte | Achado | Local | Detalhe | Correção |\n|---|---|---|---|---|\n`;
  for (const a of lista.slice(0, MAX_LINHAS_POR_NIVEL))
    md += `| ${cel(a.fonte)} | ${cel(a.titulo)} | \`${cel(a.local)}\` | ${cel(a.detalhe)} | ${cel(a.correcao)} |\n`;
  if (lista.length > MAX_LINHAS_POR_NIVEL) md += `\nMais ${lista.length - MAX_LINHAS_POR_NIVEL} no achados.json da execução.\n`;
  md += recolher ? '\n</details>\n' : '\n';
}
if (!achados.length) md += '\nNenhum achado nesta varredura.\n';

if (descartados.size) {
  md += `\n<details><summary>Descartados pelo agente como falso positivo (${descartados.size})</summary>\n\n| Fonte | Achado | Local | Motivo |\n|---|---|---|---|\n`;
  for (const a of ferramentas.filter((x) => descartados.has(x.id)))
    md += `| ${cel(a.fonte)} | ${cel(a.titulo)} | \`${cel(a.local)}\` | ${cel(descartados.get(a.id))} |\n`;
  md += '\n</details>\n';
}

if (md.length > LIMITE_ISSUE) md = `${md.slice(0, LIMITE_ISSUE)}\n\nRelatório cortado. Lista completa no achados.json da execução.\n`;
const resumo = `Nova varredura em ${data}: nota ${Math.round(nota)}/100, ${NIVEIS.map((n) => `${conta[n]} ${n}`).join(', ')}. [Execução](${process.env.GG_RUN_URL ?? '#'})`;

// Alerta no WhatsApp: crítico presente ou nota caiu 10 pontos ou mais desde a última varredura.
const anterior = Number(process.env.GG_NOTA_ANTERIOR);
const caiu = Number.isFinite(anterior) && process.env.GG_NOTA_ANTERIOR !== '' && anterior - nota >= 10;
if (conta.critico > 0 || caiu) {
  const criticos = achados.filter((a) => a.severidade === 'critico').slice(0, 5);
  const alerta = [
    `🛡️ Alberi Guard (${process.env.GG_REPO ?? ''}): nota ${Math.round(nota)}/100${caiu ? `, era ${Math.round(anterior)}` : ''}`,
    `${conta.critico} crítico(s), ${conta.alto} alto(s)`,
    ...criticos.map((a) => `• ${a.titulo.slice(0, 140)}`),
    process.env.GG_RUN_URL ?? '',
  ].join('\n');
  writeFileSync(join(dir, 'alerta.txt'), alerta);
}

writeFileSync(join(dir, 'relatorio.md'), md);
writeFileSync(join(dir, 'resumo.md'), resumo);
writeFileSync(join(dir, 'achados.json'), JSON.stringify({ conta, nota, avisos, info, custoIa: ia.custo ?? null, achados, descartados: [...descartados] }, null, 2));
console.log(resumo);
