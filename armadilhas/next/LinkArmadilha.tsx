// Link invisível para pessoas e leitores de tela; só robô que ignora o robots.txt segue.
import { LINK_ESCONDIDO } from "@/lib/armadilha";

export function LinkArmadilha() {
  return (
    <a
      href={LINK_ESCONDIDO}
      rel="nofollow"
      aria-hidden="true"
      tabIndex={-1}
      style={{ position: "absolute", left: "-10000px", width: 1, height: 1, overflow: "hidden" }}
    >
      Acesso interno
    </a>
  );
}
