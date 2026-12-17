// Envia um aviso ao WhatsApp pela ponte do monitoramento. Sem URL ou token configurados, só registra no log.
export async function avisar(texto, grupo = process.env.GG_AVISO_GRUPO || 'status_labs') {
  const url = process.env.GG_AVISO_URL;
  const token = process.env.GG_AVISO_TOKEN;
  if (!url || !token) {
    console.log(`aviso não enviado (ALBERI_GUARD_AVISO_URL/TOKEN ausentes):\n${texto}`);
    return false;
  }
  try {
    const r = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-aviso-token': token },
      body: JSON.stringify({ grupo, texto }),
      signal: AbortSignal.timeout(20000),
    });
    if (!r.ok) console.log(`aviso recusado pela ponte: ${r.status} ${await r.text().catch(() => '')}`);
    return r.ok;
  } catch (e) {
    console.log(`aviso falhou: ${e.message}`);
    return false;
  }
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const texto = process.argv.slice(2).join(' ');
  if (texto) await avisar(texto);
}
