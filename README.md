# Alberi Guard

Varredura semanal de segurança dos apps da Alberi Labs. Cada app chama o workflow reutilizável deste repositório e recebe a issue `Alberi Guard: relatório de segurança`, atualizada toda segunda com nota, achados e correção sugerida.

## Etapas

| Etapa | Ferramenta | O que pega |
|---|---|---|
| Segredos | gitleaks | chave, senha e token em qualquer commit do histórico |
| Pacotes | Trivy + OSV | CVE em dependência, **pacote malicioso** (base MAL do OSV) e Dockerfile mal configurado |
| Código | Semgrep (regras públicas + `regras/`) | SQL interpolado, XSS, upload sem limite, CORS aberto, JWT sem expiração, segredo em `NEXT_PUBLIC_`/`EXPO_PUBLIC_`, workflow inseguro |
| Configuração | `scripts/checklist.mjs` | .env versionado, porta de banco publicada no docker-compose, falta de limite contra força bruta, Swagger em produção, helmet, source maps, robots sem bloqueio de IA, proxy aberto, webhook sem validação, lockfile e scripts de instalação |
| Ataque controlado | `scripts/ataque.mjs` contra o app no ar | arquivos expostos (.env, .git), Swagger público, segredo e source map no JavaScript da página, robôs de IA e ferramentas automatizadas passando na borda, toda rota protegida chamada sem token, força bruta no login, rajada de requisições, CORS, erro com stack, TLS e portas abertas no servidor (nmap) |
| Testes logados | `scripts/logado.mjs` com duas contas de teste | empresa A lendo registros da empresa B rota por rota, troca de empresa pelo cabeçalho (x-empresa-id), injeção de prompt e falta de limite no chat com IA, rotas que geram custo (WhatsApp, e-mail, SMS) sem limite |
| Vigia dos logs | `scripts/vigia.mjs` no servidor, por SSH, só leitura | força bruta em andamento, IPs fazendo reconhecimento, sqlmap/nikto/nuclei, rajadas, volume de raspagem, robôs de IA. Roda na varredura semanal (7 dias) e todo dia em `vigia.yml` (24h) |
| Agente IA | Claude Code, só leitura | pensa como atacante: reconhecimento, força bruta, enumeração, IDOR entre empresas, SSRF, webhooks; confirma ou descarta os achados das ferramentas |

### O que o ataque faz no app

- Só GET nas rotas, sempre sem token. Rota pública sem guard nunca é chamada, só listada.
- Login: até 25 POST com e-mails inexistentes `alberi-guard-*@example.com`, parando no primeiro 429.
- Rajada: 250 GET em caminho inexistente, 20 simultâneos.
- Portas: nmap nas 1000 portas mais comuns do IP em `ALBERI_GUARD_HOST`. O IP é mascarado no relatório.

`testes_ativos: false` desliga login e rajada.

## Armadilhas (kit em `armadilhas/`)

Caminhos que nenhum usuário legítimo acessa (`/.env`, `/.git`, `/wp-login.php`, `*.php`, phpMyAdmin) e um link invisível no HTML, proibido no robots, que só robô segue. Quem toca: 404 comum, IP bloqueado 24h no app, na lista da Cloudflare (se configurada) e aviso no WhatsApp. O scanner manda `x-alberi-guard` com o token e nunca é bloqueado.

- Next 16: `armadilha.ts` em `src/lib/`, `next/proxy.ts` em `src/proxy.ts`, `<LinkArmadilha />` no layout raiz e o `LINK_ESCONDIDO` no disallow do robots.
- Nest: `armadilha.ts` e `nest/armadilha.middleware.ts` em `src/common/armadilha/`, `app.use(armadilhaMiddleware)` logo após criar o app.

Variáveis do app: `ALBERI_GUARD_TOKEN` (o mesmo do secret do scanner), `ALBERI_GUARD_APP`, `ALBERI_GUARD_AVISO_URL`, `ALBERI_GUARD_AVISO_TOKEN`, e opcionalmente `ALBERI_GUARD_CF_TOKEN`, `ALBERI_GUARD_CF_CONTA`, `ALBERI_GUARD_CF_LISTA`, `ALBERI_GUARD_IPS_LIVRES`.

Cloudflare, uma vez por conta: criar a lista de IPs `alberi_guard_bloqueados`, uma regra WAF `(ip.src in $alberi_guard_bloqueados)` com ação Block em cada zona, e um token com permissão Account Filter Lists: Edit.

## Avisos no WhatsApp

Pela rota `POST /aviso` da ponte do monitoring-labs (token próprio em `AVISO_TOKEN`, no máximo 30 por hora). Avisa quando:
- a varredura tem crítico ou a nota cai 10 pontos ou mais;
- o vigia diário acha força bruta ou ferramenta de ataque;
- alguém toca numa armadilha (um aviso por IP a cada 6h).

## Integrar num app

1. Copie `exemplos/alberi-guard.yml` para `.github/workflows/alberi-guard.yml` do app e ajuste as URLs.
   - `api_url` é a base que o navegador usa (com proxy do Next, ex. `https://app/api/proxy`).
   - Num repositório só de front, deixe só `site_url`.
2. Secrets (cada um é opcional; sem ele a etapa correspondente é pulada e aparece nos avisos):

| Secret | Para |
|---|---|
| `ANTHROPIC_API_KEY` | agente IA |
| `ALBERI_GUARD_HOST` | portas abertas e vigia |
| `ALBERI_GUARD_SSH_KEY` + input `ssh_usuario` | vigia (o usuário precisa estar no grupo `adm`) |
| `ALBERI_GUARD_TOKEN` | conferir as armadilhas sem ser bloqueado por elas |
| `ALBERI_GUARD_CONTA_A`, `ALBERI_GUARD_CONTA_B` | testes logados, formato `usuario\|senha`, de **empresas diferentes**, e a B com algum cadastro |
| `ALBERI_GUARD_AVISO_URL`, `ALBERI_GUARD_AVISO_TOKEN` | WhatsApp |

3. Dispare a primeira vez em Actions > Alberi Guard > Run workflow.

Opções em `with:`: `site_url`, `api_url`, `rota_login`, `campo_usuario`, `campo_senha`, `rota_chat`, `campo_chat`, `rotas_custo`, `ssh_usuario`, `testes_ativos`, `agente_ia`, `modelo_ia`, `max_turnos_ia`, `guard_ref`.

Em `rotas_custo`, `{email}` vira um endereço em example.com e `{telefone}` um número com DDD 00: nenhum envio chega a uma pessoa real.

4. Para o vigia diário, copie também `exemplos/alberi-guard-vigia.yml`.

## Falso positivo

- gitleaks: fingerprint no `.gitleaksignore` do app.
- Semgrep: `// nosemgrep: id-da-regra` na linha, ou caminho no `.semgrepignore`.
- Trivy: id no `.trivyignore` do app.
- O agente IA descarta falso positivo com motivo; a lista aparece recolhida no fim do relatório.
