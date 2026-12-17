// Next 16: src/proxy.ts. Copiar armadilha.ts para src/lib/armadilha.ts.
import { NextResponse, type NextRequest } from "next/server";
import { disparar, ehArmadilha, estaBloqueado, ipDe, scannerAutorizado } from "@/lib/armadilha";

export function proxy(req: NextRequest) {
  const caminho = req.nextUrl.pathname;
  const ip = ipDe((n) => req.headers.get(n));
  // Armadilha também vale atrás do proxy da API (/api/proxy/.env).
  if (ehArmadilha(caminho) || ehArmadilha(caminho.replace(/^\/api\/proxy/, ""))) {
    if (scannerAutorizado(req.headers.get("x-alberi-guard"))) {
      return new NextResponse("Not Found", { status: 404, headers: { "x-alberi-guard-armadilha": "1" } });
    }
    void disparar(ip, caminho, req.headers.get("user-agent") ?? "");
    return new NextResponse("Not Found", { status: 404 });
  }
  if (estaBloqueado(ip)) return new NextResponse("Forbidden", { status: 403 });
  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
