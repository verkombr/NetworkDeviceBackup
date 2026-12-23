"use strict";
document.addEventListener("submit", e => {
  const t = e.target.dataset.confirma;
  if (t && !confirm(t)) e.preventDefault();
});

// Filtro do painel; fica no endereço para sobreviver à atualização da página.
const campo = document.getElementById("filtro");
if (campo) {
  const abas = [...document.querySelectorAll(".abas button")];
  const corpos = [...document.querySelectorAll("#lista tbody")].map(b => [b, [...b.querySelectorAll(".fw")]]);
  const limpo = s => s.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  const h = new URLSearchParams(location.hash.slice(1));
  let sit = abas.some(a => a.dataset.f === h.get("s")) ? h.get("s") : "";
  campo.value = h.get("q") || "";
  const filtrar = () => {
    const ps = limpo(campo.value).split(/\s+/).filter(Boolean);
    let n = 0;
    for (const [b, ls] of corpos) {
      let v = 0;
      for (const l of ls) {
        const t = limpo(l.dataset.t);
        const ok = (!sit || l.dataset.s.split(/\s+/).includes(sit)) && ps.every(p => t.includes(p));
        l.hidden = !ok;
        if (ok) v++;
      }
      b.hidden = !v;
      n += v;
    }
    for (const a of abas) a.setAttribute("aria-pressed", a.dataset.f === sit);
    document.getElementById("vazio").hidden = n > 0;
    const q = new URLSearchParams();
    if (campo.value) q.set("q", campo.value);
    if (sit) q.set("s", sit);
    history.replaceState(null, "", location.pathname + (q.size ? "#" + q : ""));
  };
  campo.addEventListener("input", filtrar);
  for (const a of abas) a.addEventListener("click", () => { sit = a.dataset.f; filtrar(); });
  filtrar();
}

// Acompanha backups em andamento e recarrega quando terminam.
const lista = document.getElementById("lista"), um = document.getElementById("acompanha");
const rotulos = { fila: "Na fila", rodando: "Fazendo backup" };
let havia = um ? "ativo" in um.dataset : !!document.querySelector(".sit.fila,.sit.rodando");
async function olhar() {
  let est;
  try {
    const r = await fetch("/estado");
    if (r.status === 401) { location.href = "/entrar"; return; }
    est = await r.json();
  } catch { setTimeout(olhar, 10000); return; }
  if (um) {
    if (est[um.dataset.id]) havia = true;
    else if (havia) { location.replace(location.pathname); return; }
  } else {
    const n = Object.keys(est).length;
    if (!n && havia) { location.reload(); return; }
    havia = n > 0;
    document.getElementById("andamento").textContent = n ? n + " em andamento." : "";
    for (const l of lista.querySelectorAll(".fw")) {
      const s = est[l.dataset.id];
      const e = l.querySelector(".sit");
      if (!s) {
        if (e.matches(".fila,.rodando")) { e.className = "sit novo"; e.textContent = "Terminou"; }
        continue;
      }
      e.className = "sit " + s;
      e.textContent = rotulos[s];
    }
  }
  setTimeout(olhar, havia ? 2500 : 15000);
}
if (lista || (um && havia)) setTimeout(olhar, 1500);

// Comando da API: acompanha o proxy escolhido e copia só o que está visível.
const caminho = document.querySelector("select[name=proxy]"), linhaProxy = document.getElementById("linha-proxy");
if (caminho && linhaProxy) caminho.addEventListener("change", () => {
  const ip = caminho.selectedOptions[0].dataset.ip;
  linhaProxy.hidden = document.getElementById("nota-proxy").hidden = !ip;
  document.getElementById("ip-proxy").textContent = ip || "";
});
for (const b of document.querySelectorAll("[data-copia]")) b.addEventListener("click", async () => {
  const alvo = document.getElementById(b.dataset.copia);
  try {
    await navigator.clipboard.writeText(alvo.innerText.trimEnd() + "\n");
    b.textContent = "Copiado";
  } catch { // sem HTTPS o navegador não deixa copiar: seleciona o texto
    getSelection().selectAllChildren(alvo);
    b.textContent = "Use Ctrl+C";
  }
  setTimeout(() => { b.textContent = "Copiar"; }, 2000);
});
