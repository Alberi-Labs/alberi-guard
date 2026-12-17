// Entrega ao agente a lista numerada dos achados das ferramentas para ele confirmar ou descartar.
import { coletar } from './coletar.mjs';

const { achados, avisos, info } = coletar(process.argv[2] ?? 'gg');
const corte = (t) => String(t ?? '').slice(0, 400);
process.stdout.write(
  JSON.stringify(
    {
      avisos,
      info,
      achados: achados.slice(0, 400).map((a) => ({ ...a, detalhe: corte(a.detalhe), correcao: corte(a.correcao) })),
    },
    null,
    1,
  ),
);
