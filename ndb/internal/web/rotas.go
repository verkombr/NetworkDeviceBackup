package web

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/fortigate"
)

func id(r *http.Request) int64 { n, _ := strconv.ParseInt(r.PathValue("id"), 10, 64); return n }

func (s *Servidor) fw(r *http.Request) (banco.Firewall, error) {
	f, err := s.M.B.Firewall(id(r))
	if errors.Is(err, sql.ErrNoRows) {
		return f, naoExiste
	}
	return f, err
}

var avisos = map[string]string{
	"resumo": "Resumo enviado.", "grupos": "Lista de grupos atualizada. Marque os que devem receber e salve.", "salvo": "Alterações salvas.", "excluido": "Excluído.", "fila": "Backup iniciado.", "jafila": "Este firewall já está na fila.",
	"todos": "Backup de todos iniciado.", "chave": "Chave aceita. Backup iniciado.", "chavep": "Chave do proxy aceita.",
}

func aviso(r *http.Request) string { return avisos[r.URL.Query().Get("ok")] }

func ir(w http.ResponseWriter, r *http.Request, p string) error {
	http.Redirect(w, r, p, http.StatusSeeOther)
	return nil
}

// dia é uma marca da régua de 30 dias.
type dia struct{ Classe, Dica string }

type linha struct {
	banco.Firewall
	Dias  []dia
	Agora string
}

func (s *Servidor) painel(w http.ResponseWriter, r *http.Request, u usuario) error {
	l, err := s.M.B.Firewalls("")
	if err != nil {
		return err
	}
	const n = 30
	agora := time.Now()
	hoje := time.Date(agora.Year(), agora.Month(), agora.Day(), 0, 0, 0, 0, time.Local)
	desde := hoje.AddDate(0, 0, 1-n)
	indice := func(t int64) int {
		x := time.Unix(t, 0)
		return n - 1 - int(hoje.Sub(time.Date(x.Year(), x.Month(), x.Day(), 0, 0, 0, 0, time.Local)).Hours()/24+0.5)
	}
	marcas := map[int64]*[n]string{}
	marca := func(q string) error {
		rs, err := s.M.B.Query(q, desde.Unix())
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var f, t int64
			var st string
			if err := rs.Scan(&f, &t, &st); err != nil {
				return err
			}
			if marcas[f] == nil {
				marcas[f] = &[n]string{}
			}
			if i := indice(t); i >= 0 && i < n {
				marcas[f][i] = st
			}
		}
		return rs.Err()
	}
	// A última execução do dia vale; uma versão nova no dia tem destaque.
	if err := marca(`SELECT firewall_id,quando,CASE status WHEN 'falha' THEN 'f' ELSE 'o' END FROM execucoes WHERE quando>=? ORDER BY quando`); err != nil {
		return err
	}
	if err := marca(`SELECT firewall_id,quando,'m' FROM versoes WHERE quando>=? ORDER BY quando`); err != nil {
		return err
	}
	est := s.M.Estados()
	d := struct {
		Linhas                                 []linha
		Total, Concluidos, Falhas, Fazer, Fila int
		C                                      banco.Config
	}{Fila: len(est)}
	if d.C, err = s.M.B.Config(); err != nil {
		return err
	}
	nomes := map[string]string{"f": "falhou", "o": "sem mudanças", "m": "configuração mudou", "": "sem backup"}
	for _, f := range l {
		x := linha{Firewall: f, Agora: est[f.ID], Dias: make([]dia, n)}
		m := marcas[f.ID]
		for i := range n {
			c := ""
			if m != nil {
				c = m[i]
			}
			x.Dias[i] = dia{c, desde.AddDate(0, 0, i).Format("02/01") + ": " + nomes[c]}
		}
		if f.Ativo {
			d.Total++
		}
		switch f.Aba() {
		case "falhou":
			d.Falhas++
		case "fazer":
			d.Fazer++
		case "concluido":
			d.Concluidos++
		}
		d.Linhas = append(d.Linhas, x)
	}
	return s.mostrar(w, 200, "painel", pagina{Titulo: "Firewalls", Secao: "painel", U: u, Aviso: aviso(r), D: d})
}

func (s *Servidor) estado(w http.ResponseWriter, _ *http.Request, _ usuario) error {
	w.Header().Set("Content-Type", "application/json")
	return json.NewEncoder(w).Encode(s.M.Estados())
}

func (s *Servidor) firewall(w http.ResponseWriter, r *http.Request, u usuario) error {
	f, err := s.fw(r)
	if err != nil {
		return err
	}
	v, err := s.M.B.Versoes(f.ID)
	if err != nil {
		return err
	}
	e, err := s.M.B.Execucoes(f.ID, 15)
	if err != nil {
		return err
	}
	var px banco.Proxy
	if f.ProxyID != 0 {
		if px, err = s.M.B.Proxy(f.ProxyID); err != nil {
			return err
		}
	}
	return s.mostrar(w, 200, "firewall", pagina{Titulo: f.Nome, Secao: "painel", U: u, Aviso: aviso(r), D: map[string]any{
		"F": f, "V": v, "E": e, "P": px, "Agora": s.M.Estados()[f.ID]}})
}

// conteudo aceita o número de uma versão ou "ultimo".
func (s *Servidor) conteudo(f banco.Firewall, v string) (string, string, error) {
	if v == "ultimo" {
		if f.OkEm == 0 {
			if u, err := s.M.B.UltimaVersao(f.ID); err != nil || u == nil {
				return "", "", naoExiste
			}
		}
		t, err := s.M.V.LerUltimo(f.ID)
		return t, "mais-recente", err
	}
	var h string
	var q int64
	err := s.M.B.QueryRow(`SELECT hash,quando FROM versoes WHERE id=? AND firewall_id=?`, v, f.ID).Scan(&h, &q)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", naoExiste
	} else if err != nil {
		return "", "", err
	}
	t, err := s.M.V.Ler(f.ID, h)
	return t, time.Unix(q, 0).Format("2006-01-02_1504"), err
}

func (s *Servidor) verVersao(w http.ResponseWriter, r *http.Request, u usuario) error {
	f, err := s.fw(r)
	if err != nil {
		return err
	}
	t, _, err := s.conteudo(f, r.PathValue("v"))
	if err != nil {
		return err
	}
	return s.mostrar(w, 200, "versao", pagina{Titulo: f.Nome, Secao: "painel", U: u, D: map[string]any{"F": f, "V": r.PathValue("v"), "T": para(u)(t)}})
}

// para escolhe o quanto esconder da configuração conforme o perfil.
func para(u usuario) func(string) string {
	if u.Admin() {
		return fortigate.Mascarar
	}
	return fortigate.Ocultar
}

var reArquivo = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

func (s *Servidor) baixar(w http.ResponseWriter, r *http.Request, u usuario) error {
	f, err := s.fw(r)
	if err != nil {
		return err
	}
	t, quando, err := s.conteudo(f, r.PathValue("v"))
	if err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, "Baixou a configuração de "+f.Nome+" ("+quando+")")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+reArquivo.ReplaceAllString(f.Nome, "_")+"_"+quando+`.conf"`)
	_, err = w.Write([]byte(t))
	return err
}

type parte struct{ Classe, Texto string }

func (s *Servidor) comparar(w http.ResponseWriter, r *http.Request, u usuario) error {
	f, err := s.fw(r)
	if err != nil {
		return err
	}
	vs, err := s.M.B.Versoes(f.ID)
	if err != nil {
		return err
	}
	de, _ := strconv.ParseInt(r.FormValue("de"), 10, 64)
	ate, _ := strconv.ParseInt(r.FormValue("ate"), 10, 64)
	var a, b *banco.Versao
	for i := range vs {
		if vs[i].ID == ate {
			b = &vs[i]
			if de == 0 && i+1 < len(vs) {
				a = &vs[i+1]
			}
		}
		if vs[i].ID == de {
			a = &vs[i]
		}
	}
	if a == nil || b == nil {
		return erroHTTP{404, "Escolha duas versões deste firewall para comparar."}
	}
	if a.Quando > b.Quando {
		a, b = b, a
	}
	ta, err := s.M.V.Ler(f.ID, a.Hash)
	if err != nil {
		return err
	}
	tb, err := s.M.V.Ler(f.ID, b.Hash)
	if err != nil {
		return err
	}
	dif, mais, menos, err := s.M.V.Comparar(f.ID, para(u)(ta), para(u)(tb))
	if err != nil {
		return err
	}
	var ps []parte
	cortado := false
	for l := range strings.Lines(dif) {
		if len(ps) == 20000 {
			cortado = true
			break
		}
		c := ""
		switch l[0] {
		case '+':
			c = "mais"
		case '-':
			c = "menos"
		case '@':
			c = "salto"
			if _, sec, ok := strings.Cut(l[2:], "@@"); ok {
				l = strings.TrimSpace(sec) + "\n"
			}
		}
		ps = append(ps, parte{c, l})
	}
	return s.mostrar(w, 200, "comparar", pagina{Titulo: "Comparar " + f.Nome, Secao: "painel", U: u, D: map[string]any{
		"F": f, "A": a, "B": b, "L": ps, "Mais": mais, "Menos": menos, "Vs": vs, "Cortado": cortado}})
}

type achado struct {
	F      banco.Firewall
	Linhas []ocorrencia
	Resto  int
}
type ocorrencia struct {
	N               int
	Caminho, Trecho string
}

// Procurar devolve as linhas que contêm o termo e em que bloco da configuração estão.
func Procurar(texto, termo string, limite int) (r []ocorrencia, resto int) {
	termo = strings.ToLower(termo)
	var pilha []string
	n := 0
	for l := range strings.SplitSeq(texto, "\n") {
		n++
		t := strings.TrimSpace(l)
		if strings.Contains(strings.ToLower(t), termo) {
			if len(r) < limite {
				r = append(r, ocorrencia{n, strings.Join(pilha, " / "), t})
			} else {
				resto++
			}
		}
		switch {
		case strings.HasPrefix(t, "config "), strings.HasPrefix(t, "edit "):
			pilha = append(pilha, t)
		case (t == "end" || t == "next") && len(pilha) > 0:
			if t == "end" && strings.HasPrefix(pilha[len(pilha)-1], "edit ") && len(pilha) > 1 {
				pilha = pilha[:len(pilha)-1] // bloco fechado direto, sem "next"
			}
			pilha = pilha[:len(pilha)-1]
		}
	}
	return
}

func (s *Servidor) buscar(w http.ResponseWriter, r *http.Request, u usuario) error {
	termo := strings.TrimSpace(r.FormValue("q"))
	d := map[string]any{"Q": termo}
	if termo == "" {
		return s.mostrar(w, 200, "buscar", pagina{Titulo: "Buscar nas configurações", Secao: "buscar", U: u, D: d})
	}
	if len([]rune(termo)) < 3 {
		return s.mostrar(w, 200, "buscar", pagina{Titulo: "Buscar nas configurações", Secao: "buscar", U: u, Erro: "Digite pelo menos 3 caracteres.", D: d})
	}
	l, err := s.M.B.Firewalls(`WHERE EXISTS(SELECT 1 FROM versoes WHERE firewall_id=f.id)`)
	if err != nil {
		return err
	}
	res := make([]achado, len(l))
	falhou := make([]bool, len(l))
	var wg sync.WaitGroup
	vaga := make(chan struct{}, 6)
	for i, f := range l {
		wg.Add(1)
		vaga <- struct{}{}
		go func() {
			defer func() { <-vaga; wg.Done() }()
			t, err := s.M.V.LerUltimo(f.ID)
			if err != nil {
				falhou[i] = true
				return
			}
			res[i].F = f
			res[i].Linhas, res[i].Resto = Procurar(para(u)(t), termo, 15)
		}()
	}
	wg.Wait()
	var ok []achado
	semLer := 0
	for i, a := range res {
		if falhou[i] {
			semLer++
		} else if len(a.Linhas) > 0 {
			ok = append(ok, a)
		}
	}
	d["R"], d["Total"], d["SemLer"] = ok, len(l), semLer
	return s.mostrar(w, 200, "buscar", pagina{Titulo: "Buscar nas configurações", Secao: "buscar", U: u, D: d})
}

// ---- cadastro ----

type item struct {
	ID   int64
	Nome string
	N    int
}

func (s *Servidor) listaGrupos() ([]item, error) {
	q, err := s.M.B.Query(`SELECT id,nome,(SELECT count(*) FROM firewalls WHERE grupo_id=grupos.id) FROM grupos ORDER BY nome COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var r []item
	for q.Next() {
		var i item
		if err := q.Scan(&i.ID, &i.Nome, &i.N); err != nil {
			return nil, err
		}
		r = append(r, i)
	}
	return r, q.Err()
}

func (s *Servidor) formFirewall(w http.ResponseWriter, u usuario, f banco.Firewall, erro string) error {
	g, err := s.listaGrupos()
	if err != nil {
		return err
	}
	p, err := s.M.B.Proxies()
	if err != nil {
		return err
	}
	c, err := s.M.B.Config()
	if err != nil {
		return err
	}
	t, cod := "Editar "+f.Nome, 200
	if f.ID == 0 {
		t = "Novo firewall"
	}
	if erro != "" {
		cod = 422
	}
	return s.mostrar(w, cod, "firewall_form", pagina{Titulo: t, Secao: "painel", U: u, Erro: erro, D: map[string]any{"F": f, "G": g, "P": p, "C": c}})
}

func (s *Servidor) editarFirewall(w http.ResponseWriter, r *http.Request, u usuario) error {
	f := banco.Firewall{Porta: 22, PortaAPI: 443, Metodo: banco.SSH, GrupoID: 1, Ativo: true}
	if r.PathValue("id") != "" {
		var err error
		if f, err = s.fw(r); err != nil {
			return err
		}
	}
	return s.formFirewall(w, u, f, "")
}

func campos(r *http.Request) (nome, host string, porta int, erro string) {
	nome, host = strings.TrimSpace(r.FormValue("nome")), strings.TrimSpace(r.FormValue("host"))
	porta, _ = strconv.Atoi(r.FormValue("porta"))
	switch {
	case nome == "" || len(nome) > 100:
		erro = "Informe um nome de até 100 caracteres."
	case host == "" || strings.ContainsAny(host, " /\\@\t\"'"):
		erro = "Informe um IP ou nome de host válido."
	case porta < 1 || porta > 65535:
		erro = "A porta vai de 1 a 65535."
	}
	return
}

func (s *Servidor) salvarFirewall(w http.ResponseWriter, r *http.Request, u usuario) error {
	var f banco.Firewall
	if r.PathValue("id") != "" {
		var err error
		if f, err = s.fw(r); err != nil {
			return err
		}
	}
	antes := f
	var erro string
	f.Metodo = banco.SSH
	if r.FormValue("metodo") == banco.API {
		f.Metodo = banco.API
	}
	f.Nome, f.Host, f.Porta, erro = campos(r)
	f.PortaAPI, _ = strconv.Atoi(r.FormValue("porta_api"))
	if f.Metodo == banco.API && erro == "" && (f.PortaAPI < 1 || f.PortaAPI > 65535) {
		erro = "A porta vai de 1 a 65535."
	} else if f.PortaAPI < 1 || f.PortaAPI > 65535 {
		f.PortaAPI = 443
	}
	if x := strings.TrimSpace(r.FormValue("token")); x != "" {
		f.Token = s.M.C.Cifrar(x)
	} else if f.Token != "" && (antes.Host != f.Host || antes.PortaAPI != f.PortaAPI || strconv.FormatInt(antes.ProxyID, 10) != r.FormValue("proxy")) {
		// O token vale como senha de administrador: não vai para outro endereço sem ser digitado de novo.
		if f.Token = ""; f.Metodo == banco.API && erro == "" {
			erro = "O endereço mudou. Digite o token de novo para confirmar o envio a ele."
		}
	}
	if f.Metodo == banco.API && f.Token == "" && erro == "" {
		erro = "Informe o token da API."
	}
	f.GrupoID, _ = strconv.ParseInt(r.FormValue("grupo"), 10, 64)
	f.ProxyID, _ = strconv.ParseInt(r.FormValue("proxy"), 10, 64)
	f.Ativo = r.FormValue("ativo") == "1"
	if r.FormValue("credencial") == "propria" {
		f.Usuario = strings.TrimSpace(r.FormValue("usuario"))
		if x := r.FormValue("senha"); x != "" {
			f.Senha = s.M.C.Cifrar(x)
		}
		if erro == "" && (f.Usuario == "" || f.Senha == "") {
			erro = "Informe usuário e senha próprios, ou use a credencial padrão."
		}
	} else {
		f.Usuario, f.Senha = "", ""
	}
	if erro != "" {
		return s.formFirewall(w, u, f, erro)
	}
	var px any
	if f.ProxyID != 0 {
		px = f.ProxyID
	}
	if f.ID == 0 {
		res, err := s.M.B.Exec(`INSERT INTO firewalls(nome,host,porta,grupo_id,proxy_id,usuario,senha,ativo,metodo,porta_api,token) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
			f.Nome, f.Host, f.Porta, f.GrupoID, px, f.Usuario, f.Senha, f.Ativo, f.Metodo, f.PortaAPI, f.Token)
		if err != nil {
			return err
		}
		f.ID, _ = res.LastInsertId()
		s.M.B.Auditar(u.Nome, "Cadastrou o firewall "+f.Nome)
		if f.Ativo {
			s.M.Enfileirar(f.ID, "cadastro")
		}
	} else {
		if _, err := s.M.B.Exec(`UPDATE firewalls SET nome=?,host=?,porta=?,grupo_id=?,proxy_id=?,usuario=?,senha=?,ativo=?,metodo=?,porta_api=?,token=? WHERE id=?`,
			f.Nome, f.Host, f.Porta, f.GrupoID, px, f.Usuario, f.Senha, f.Ativo, f.Metodo, f.PortaAPI, f.Token, f.ID); err != nil {
			return err
		}
		// Endereço novo pode ser outro equipamento: registra a chave de novo.
		if antes.Host != f.Host || antes.Porta != f.Porta || antes.PortaAPI != f.PortaAPI || antes.ProxyID != f.ProxyID {
			s.M.B.Exec(`UPDATE firewalls SET chaves='[]',chave_nova='' WHERE id=?`, f.ID)
		}
		s.M.B.Auditar(u.Nome, "Alterou o firewall "+f.Nome)
	}
	return ir(w, r, fmt.Sprintf("/firewalls/%d?ok=salvo", f.ID))
}

func (s *Servidor) excluirFirewall(w http.ResponseWriter, r *http.Request, u usuario) error {
	f, err := s.fw(r)
	if err != nil {
		return err
	}
	if strings.TrimSpace(r.FormValue("confirma")) != f.Nome {
		return s.formFirewall(w, u, f, "Para excluir, digite o nome do firewall exatamente como está.")
	}
	if s.M.Estados()[f.ID] != "" {
		return s.formFirewall(w, u, f, "Há um backup em andamento. Espere terminar para excluir.")
	}
	if _, err := s.M.B.Exec(`DELETE FROM firewalls WHERE id=?`, f.ID); err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, "Excluiu o firewall "+f.Nome+" e seu histórico")
	if err := s.M.V.Apagar(f.ID); err != nil {
		return err
	}
	return ir(w, r, "/?ok=excluido")
}

func (s *Servidor) fazerBackup(w http.ResponseWriter, r *http.Request, u usuario) error {
	f, err := s.fw(r)
	if err != nil {
		return err
	}
	ok := "fila"
	if !s.M.Enfileirar(f.ID, "manual") {
		ok = "jafila"
	}
	if r.FormValue("volta") == "painel" {
		return ir(w, r, "/?ok="+ok)
	}
	return ir(w, r, fmt.Sprintf("/firewalls/%d?ok=%s", f.ID, ok))
}

func (s *Servidor) backupTodos(w http.ResponseWriter, r *http.Request, u usuario) error {
	n, err := s.M.EnfileirarTodos("manual")
	if err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, fmt.Sprintf("Iniciou backup de todos (%d)", n))
	return ir(w, r, "/?ok=todos")
}

func (s *Servidor) aceitarChave(tab string) rota {
	return func(w http.ResponseWriter, r *http.Request, u usuario) error {
		var nome, nova string
		var chaves []string
		if tab == "firewalls" {
			f, err := s.fw(r)
			if err != nil {
				return err
			}
			nome, nova, chaves = f.Nome, f.ChaveNova, f.Chaves
		} else {
			p, err := s.proxy(r)
			if err != nil {
				return err
			}
			nome, nova, chaves = p.Nome, p.ChaveNova, p.Chaves
		}
		// Só aceita a chave que a pessoa viu na tela.
		if nova == "" || nova != r.FormValue("chave") {
			return erroHTTP{409, "A chave mudou desde que a tela foi aberta. Volte e confira de novo."}
		}
		if _, err := s.M.B.Exec(`UPDATE `+tab+` SET chaves=?,chave_nova='' WHERE id=?`, banco.Texto(append(chaves, nova)), id(r)); err != nil {
			return err
		}
		s.M.B.Auditar(u.Nome, "Aceitou a nova chave SSH de "+nome+": "+nova)
		if tab == "firewalls" {
			s.M.Enfileirar(id(r), "manual")
			return ir(w, r, fmt.Sprintf("/firewalls/%d?ok=chave", id(r)))
		}
		return ir(w, r, "/proxies?ok=chavep")
	}
}

func (s *Servidor) proxy(r *http.Request) (banco.Proxy, error) {
	p, err := s.M.B.Proxy(id(r))
	if errors.Is(err, sql.ErrNoRows) {
		return p, naoExiste
	}
	return p, err
}

func (s *Servidor) proxies(w http.ResponseWriter, r *http.Request, u usuario) error {
	l, err := s.M.B.Proxies()
	if err != nil {
		return err
	}
	return s.mostrar(w, 200, "proxies", pagina{Titulo: "Proxies", Secao: "proxies", U: u, Aviso: aviso(r), D: l})
}

func (s *Servidor) formProxy(w http.ResponseWriter, u usuario, p banco.Proxy, erro string) error {
	t, cod := "Editar "+p.Nome, 200
	if p.ID == 0 {
		t = "Novo proxy"
	}
	if erro != "" {
		cod = 422
	}
	return s.mostrar(w, cod, "proxy_form", pagina{Titulo: t, Secao: "proxies", U: u, Erro: erro, D: p})
}

func (s *Servidor) editarProxy(w http.ResponseWriter, r *http.Request, u usuario) error {
	p := banco.Proxy{Porta: 22, Simultaneos: 3}
	if r.PathValue("id") != "" {
		var err error
		if p, err = s.proxy(r); err != nil {
			return err
		}
	}
	return s.formProxy(w, u, p, "")
}

func (s *Servidor) salvarProxy(w http.ResponseWriter, r *http.Request, u usuario) error {
	var p banco.Proxy
	if r.PathValue("id") != "" {
		var err error
		if p, err = s.proxy(r); err != nil {
			return err
		}
	}
	antes := p
	var erro string
	p.Nome, p.Host, p.Porta, erro = campos(r)
	p.Usuario = strings.TrimSpace(r.FormValue("usuario"))
	p.Simultaneos, _ = strconv.Atoi(r.FormValue("simultaneos"))
	if x := r.FormValue("senha"); x != "" {
		p.Senha = s.M.C.Cifrar(x)
	}
	switch {
	case erro != "":
	case p.Usuario == "" || p.Senha == "":
		erro = "Informe usuário e senha do proxy."
	case p.Simultaneos < 1 || p.Simultaneos > 10:
		erro = "Backups ao mesmo tempo: de 1 a 10."
	}
	if erro != "" {
		return s.formProxy(w, u, p, erro)
	}
	var err error
	if p.ID == 0 {
		_, err = s.M.B.Exec(`INSERT INTO proxies(nome,host,porta,usuario,senha,simultaneos) VALUES(?,?,?,?,?,?)`, p.Nome, p.Host, p.Porta, p.Usuario, p.Senha, p.Simultaneos)
	} else {
		if antes.Host != p.Host || antes.Porta != p.Porta {
			p.Chaves, p.ChaveNova = nil, ""
		}
		_, err = s.M.B.Exec(`UPDATE proxies SET nome=?,host=?,porta=?,usuario=?,senha=?,simultaneos=?,chaves=?,chave_nova=? WHERE id=?`,
			p.Nome, p.Host, p.Porta, p.Usuario, p.Senha, p.Simultaneos, banco.Texto(p.Chaves), p.ChaveNova, p.ID)
	}
	if banco.Duplicado(err) {
		return s.formProxy(w, u, p, "Já existe um proxy com esse nome.")
	} else if err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, "Salvou o proxy "+p.Nome)
	return ir(w, r, "/proxies?ok=salvo")
}

func (s *Servidor) excluirProxy(w http.ResponseWriter, r *http.Request, u usuario) error {
	p, err := s.proxy(r)
	if err != nil {
		return err
	}
	if p.Firewalls > 0 {
		return s.formProxy(w, u, p, fmt.Sprintf("Este proxy atende %d firewalls. Mude o acesso deles antes de excluir.", p.Firewalls))
	}
	if _, err := s.M.B.Exec(`DELETE FROM proxies WHERE id=?`, p.ID); err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, "Excluiu o proxy "+p.Nome)
	return ir(w, r, "/proxies?ok=excluido")
}

func (s *Servidor) telaGrupos(w http.ResponseWriter, u usuario, av, erro string) error {
	g, err := s.listaGrupos()
	if err != nil {
		return err
	}
	cod := 200
	if erro != "" {
		cod = 422
	}
	return s.mostrar(w, cod, "grupos", pagina{Titulo: "Grupos", Secao: "grupos", U: u, Aviso: av, Erro: erro, D: g})
}

func (s *Servidor) grupos(w http.ResponseWriter, r *http.Request, u usuario) error {
	return s.telaGrupos(w, u, aviso(r), "")
}

func (s *Servidor) salvarGrupo(w http.ResponseWriter, r *http.Request, u usuario) error {
	nome := strings.TrimSpace(r.FormValue("nome"))
	if nome == "" || len(nome) > 100 {
		return s.telaGrupos(w, u, "", "Informe um nome de até 100 caracteres.")
	}
	var err error
	if g := r.FormValue("id"); g != "" {
		_, err = s.M.B.Exec(`UPDATE grupos SET nome=? WHERE id=?`, nome, g)
	} else {
		_, err = s.M.B.Exec(`INSERT INTO grupos(nome) VALUES(?)`, nome)
	}
	if banco.Duplicado(err) {
		return s.telaGrupos(w, u, "", "Já existe um grupo com esse nome.")
	} else if err != nil {
		return err
	}
	return ir(w, r, "/grupos?ok=salvo")
}

func (s *Servidor) excluirGrupo(w http.ResponseWriter, r *http.Request, u usuario) error {
	if id(r) == 1 {
		return s.telaGrupos(w, u, "", "Este grupo recebe os firewalls sem grupo e não pode ser excluído.")
	}
	tx, err := s.M.B.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE firewalls SET grupo_id=1 WHERE grupo_id=?`, id(r)); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM grupos WHERE id=?`, id(r)); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return ir(w, r, "/grupos?ok=excluido")
}

// ---- ajustes ----

func (s *Servidor) telaAjustes(w http.ResponseWriter, u usuario, av, erro string) error {
	c, err := s.M.B.Config()
	if err != nil {
		return err
	}
	type us struct {
		ID          int64
		Nome, Papel string
	}
	type au struct {
		Quando        int64
		Usuario, Acao string
	}
	type grupo struct {
		banco.GrupoWA
		Marcado bool
	}
	var grupos []grupo
	avulsos := slices.Clone(c.AlertaDestinos)
	for _, g := range c.AlertaGrupos {
		grupos = append(grupos, grupo{g, slices.Contains(c.AlertaDestinos, g.ID)})
		avulsos = slices.DeleteFunc(avulsos, func(d string) bool { return d == g.ID })
	}
	slices.SortStableFunc(grupos, func(a, b grupo) int { // marcados primeiro
		if a.Marcado == b.Marcado {
			return 0
		} else if a.Marcado {
			return -1
		}
		return 1
	})
	var usuarios []us
	var registro []au
	q, err := s.M.B.Query(`SELECT id,nome,papel FROM usuarios ORDER BY nome`)
	if err != nil {
		return err
	}
	for q.Next() {
		var x us
		q.Scan(&x.ID, &x.Nome, &x.Papel)
		usuarios = append(usuarios, x)
	}
	q.Close()
	if q, err = s.M.B.Query(`SELECT quando,usuario,acao FROM auditoria ORDER BY id DESC LIMIT 50`); err != nil {
		return err
	}
	for q.Next() {
		var x au
		q.Scan(&x.Quando, &x.Usuario, &x.Acao)
		registro = append(registro, x)
	}
	q.Close()
	cod := 200
	if erro != "" {
		cod = 422
	}
	return s.mostrar(w, cod, "ajustes", pagina{Titulo: "Ajustes", Secao: "ajustes", U: u, Aviso: av, Erro: erro,
		D: map[string]any{"C": c, "Us": usuarios, "Reg": registro, "Grupos": grupos, "Avulsos": avulsos}})
}

func (s *Servidor) ajustes(w http.ResponseWriter, r *http.Request, u usuario) error {
	return s.telaAjustes(w, u, aviso(r), "")
}

func (s *Servidor) salvarCredencial(w http.ResponseWriter, r *http.Request, u usuario) error {
	nome := strings.TrimSpace(r.FormValue("usuario"))
	if nome == "" {
		return s.telaAjustes(w, u, "", "Informe o usuário de backup.")
	}
	if err := s.M.B.Definir("usuario", nome); err != nil {
		return err
	}
	if x := r.FormValue("senha"); x != "" {
		if err := s.M.B.Definir("senha", s.M.C.Cifrar(x)); err != nil {
			return err
		}
	}
	s.M.B.Auditar(u.Nome, "Alterou a credencial padrão")
	return ir(w, r, "/ajustes?ok=salvo")
}

var reAPIUsuario = regexp.MustCompile(`^[A-Za-z0-9_-]{1,35}$`)

func (s *Servidor) salvarAPI(w http.ResponseWriter, r *http.Request, u usuario) error {
	nome := strings.TrimSpace(r.FormValue("nome"))
	if !reAPIUsuario.MatchString(nome) {
		return s.telaAjustes(w, u, "", "O nome do usuário de API aceita letras, números, hífen e sublinhado, até 35 caracteres.")
	}
	var ips []string
	for _, x := range strings.FieldsFunc(r.FormValue("origens"), func(c rune) bool { return c == ',' || c == ';' || unicode.IsSpace(c) }) {
		a, err := netip.ParseAddr(x)
		if err != nil || !a.Is4() {
			return s.telaAjustes(w, u, "", "IP de origem inválido: "+x+".")
		}
		if !slices.Contains(ips, a.String()) {
			ips = append(ips, a.String())
		}
	}
	if err := s.M.B.Definir("api_usuario", nome); err != nil {
		return err
	}
	if err := s.M.B.Definir("api_origens", banco.Texto(ips)); err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, "Alterou o usuário de API sugerido")
	return ir(w, r, "/ajustes?ok=salvo")
}

func (s *Servidor) salvarAgenda(w http.ResponseWriter, r *http.Request, u usuario) error {
	h, err := time.Parse("15:04", r.FormValue("hora"))
	if err != nil {
		return s.telaAjustes(w, u, "", "Informe o horário como 02:00.")
	}
	n, _ := strconv.Atoi(r.FormValue("simultaneos"))
	if n < 1 || n > 50 {
		return s.telaAjustes(w, u, "", "Backups ao mesmo tempo: de 1 a 50.")
	}
	hora, ativa := h.Format("15:04"), "0"
	if r.FormValue("ativa") == "1" {
		ativa = "1"
	}
	ajustar := "0"
	if r.FormValue("console") == "1" {
		ajustar = "1"
	}
	antes, err := s.M.B.Config()
	if err != nil {
		return err
	}
	// Ligar ou mudar para um horário que já passou vale a partir de amanhã.
	agora := time.Now()
	if (!antes.AgendaAtiva || antes.AgendaHora != hora) && agora.Format("15:04") >= hora {
		if err := s.M.B.Definir("ultima_agenda", agora.Format("2006-01-02")); err != nil {
			return err
		}
	}
	for k, v := range map[string]string{"agenda_hora": hora, "simultaneos": strconv.Itoa(n), "ajustar_console": ajustar} {
		if err := s.M.B.Definir(k, v); err != nil {
			return err
		}
	}
	if err := s.M.B.Definir("agenda_ativa", ativa); err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, "Alterou a rotina de backup")
	return ir(w, r, "/ajustes?ok=salvo")
}

var reNumero = regexp.MustCompile(`^[0-9]{12,15}$|^[0-9-]{10,40}@g\.us$`)

// numeros aceita um por linha ou separados por vírgula; completa o 55 quando falta.
func numeros(t string) (r []string, erro string) {
	for _, x := range strings.FieldsFunc(t, func(c rune) bool { return c == '\n' || c == ',' || c == ';' }) {
		x = strings.TrimSpace(x)
		if x == "" {
			continue
		}
		n := x
		if !strings.HasSuffix(x, "@g.us") {
			n = strings.Map(func(c rune) rune {
				if c >= '0' && c <= '9' {
					return c
				}
				return -1
			}, x)
			if len(n) == 10 || len(n) == 11 {
				n = "55" + n
			}
		}
		if !reNumero.MatchString(n) {
			return nil, "Número inválido: " + x + ". Use DDD e número, como 11 90000-0000, ou o ID do grupo, que termina em @g.us."
		}
		if !slices.Contains(r, n) {
			r = append(r, n)
		}
	}
	return r, ""
}

// baseEvolution guarda só o endereço base; os caminhos ficam por conta do ndb.
func baseEvolution(x string) (string, bool) {
	x = strings.TrimSpace(x)
	if x == "" {
		return "", true
	}
	if !strings.Contains(x, "://") {
		x = "http://" + x
	}
	u, err := url.Parse(x)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	c := strings.TrimRight(u.Path, "/")
	c = strings.TrimSuffix(c, "/send/text")
	return u.Scheme + "://" + u.Host + strings.TrimRight(c, "/"), true
}

func (s *Servidor) salvarAlertas(w http.ResponseWriter, r *http.Request, u usuario) error {
	modo, acao := r.FormValue("modo"), r.FormValue("acao")
	destinos, erro := numeros(r.FormValue("destinos") + "\n" + strings.Join(r.Form["grupo"], "\n"))
	c, err := s.M.B.Config()
	if err != nil {
		return err
	}
	base, urlOK := baseEvolution(r.FormValue("url"))
	hora, errHora := time.Parse("15:04", r.FormValue("hora"))
	chave, novaChave := c.AlertaChave, strings.TrimSpace(r.FormValue("chave"))
	if novaChave != "" {
		chave = s.M.C.Cifrar(novaChave)
	}
	falta := base == "" || chave == ""
	switch {
	case erro != "":
	case !urlOK:
		erro = "Confira o endereço da Evolution. Exemplo: http://servidor:8080."
	case novaChave == "" && chave != "" && c.AlertaURL != "" && base != c.AlertaURL:
		erro = "O endereço mudou. Digite o token de novo para confirmar o envio a ele."
	case errHora != nil:
		erro = "Informe o horário como 08:30."
	case modo != "" && modo != "problemas" && modo != "sempre":
		erro = "Escolha quando enviar."
	case acao == "grupos" && falta:
		erro = "Para buscar os grupos, preencha o endereço e o token da instância."
	case acao != "grupos" && (modo != "" || acao == "resumo") && (falta || len(destinos) == 0):
		erro = "Para enviar, preencha o endereço, o token e pelo menos um grupo ou número."
	}
	if erro != "" {
		return s.telaAjustes(w, u, "", erro)
	}
	if acao == "grupos" && len(destinos) == 0 {
		modo = "" // ainda não há para quem enviar
	}
	// Ligar ou mudar para um horário que já passou vale a partir de amanhã.
	h, agora := hora.Format("15:04"), time.Now()
	if modo != "" && (c.AlertaModo == "" || c.AlertaHora != h) && agora.Format("15:04") >= h {
		if err := s.M.B.Definir("ultimo_alerta", agora.Format("2006-01-02")); err != nil {
			return err
		}
	}
	for _, x := range [][2]string{{"alerta_hora", h}, {"alerta_url", base}, {"alerta_chave", chave}, {"alerta_destinos", banco.Texto(destinos)}, {"alerta_modo", modo}} {
		if err := s.M.B.Definir(x[0], x[1]); err != nil {
			return err
		}
	}
	s.M.B.Auditar(u.Nome, "Alterou o resumo por WhatsApp")
	switch acao {
	case "grupos":
		n, err := s.M.BuscarGrupos()
		if err != nil {
			return s.telaAjustes(w, u, "", "Não foi possível buscar os grupos: "+err.Error())
		}
		if n == 0 {
			return s.telaAjustes(w, u, "", "O número dessa instância não participa de nenhum grupo.")
		}
		return ir(w, r, "/ajustes?ok=grupos#avisos")
	case "resumo":
		if err := s.M.EnviarResumo(agora, false); err != nil {
			return s.telaAjustes(w, u, "", "Ajustes salvos, mas o envio falhou: "+err.Error())
		}
		return ir(w, r, "/ajustes?ok=resumo")
	}
	return ir(w, r, "/ajustes?ok=salvo")
}

func SalvarUsuario(b *banco.Banco, nome, senha, papel string) error {
	if len(senha) < 10 || len(senha) > 72 {
		return errors.New("a senha precisa ter de 10 a 72 caracteres")
	}
	if nome == "" || len(nome) > 60 {
		return errors.New("informe o nome do usuário")
	}
	if papel != "admin" && papel != "leitura" {
		return errors.New("o perfil é admin ou leitura")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(senha), 11)
	if err != nil {
		return err
	}
	if _, err = b.Exec(`INSERT INTO usuarios(nome,hash,papel,criado) VALUES(?,?,?,?) ON CONFLICT(nome) DO UPDATE SET hash=excluded.hash,papel=excluded.papel`,
		nome, string(h), papel, time.Now().Unix()); err != nil {
		return err
	}
	_, err = b.Exec(`DELETE FROM sessoes WHERE usuario_id=(SELECT id FROM usuarios WHERE nome=?)`, nome)
	return err
}

func (s *Servidor) salvarUsuario(w http.ResponseWriter, r *http.Request, u usuario) error {
	nome, papel := strings.TrimSpace(r.FormValue("nome")), r.FormValue("papel")
	if strings.EqualFold(nome, u.Nome) && papel != "admin" {
		return s.telaAjustes(w, u, "", "Você não pode tirar o próprio acesso de administrador.")
	}
	if err := SalvarUsuario(s.M.B, nome, r.FormValue("senha"), papel); err != nil {
		return s.telaAjustes(w, u, "", strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
	}
	s.M.B.Auditar(u.Nome, "Salvou o usuário "+nome+" ("+papel+")")
	return ir(w, r, "/ajustes?ok=salvo")
}

func (s *Servidor) excluirUsuario(w http.ResponseWriter, r *http.Request, u usuario) error {
	if id(r) == u.ID {
		return s.telaAjustes(w, u, "", "Você não pode excluir o próprio usuário.")
	}
	if _, err := s.M.B.Exec(`DELETE FROM usuarios WHERE id=?`, id(r)); err != nil {
		return err
	}
	s.M.B.Auditar(u.Nome, fmt.Sprintf("Excluiu o usuário nº %d", id(r)))
	return ir(w, r, "/ajustes?ok=excluido")
}
