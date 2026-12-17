// NestJS: app.use(armadilhaMiddleware) no main.ts, antes das rotas. Copiar armadilha.ts para src/common/armadilha.ts.
import type { NextFunction, Request, Response } from 'express';
import { disparar, ehArmadilha, estaBloqueado, ipDe, scannerAutorizado } from './armadilha';

export function armadilhaMiddleware(req: Request, res: Response, next: NextFunction): void {
  const cabecalho = (n: string): string | undefined => {
    const v = req.headers[n];
    return Array.isArray(v) ? v[0] : v;
  };
  const ip = ipDe(cabecalho, req.socket.remoteAddress);
  if (ehArmadilha(req.path)) {
    if (scannerAutorizado(cabecalho('x-alberi-guard'))) {
      res.setHeader('x-alberi-guard-armadilha', '1');
      res.status(404).send('Not Found');
      return;
    }
    void disparar(ip, req.path, cabecalho('user-agent') ?? '');
    res.status(404).send('Not Found');
    return;
  }
  if (estaBloqueado(ip)) {
    res.status(403).send('Forbidden');
    return;
  }
  next();
}
