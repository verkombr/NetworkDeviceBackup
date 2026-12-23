package web

import (
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/cofre"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/motor"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/versoes"
)

const cfgA = "#config-version=x\nconfig system global\n    set hostname \"A\"\nend\nconfig system admin\n    edit \"admin\"\n        set password ENC SEGREDOaaa==\n    next\nend\n"

var servidorDe = map[string]*Servidor{}

func montar(t *testing.T) (*httptest.Server, *banco.Banco) {
	d := t.TempDir()
	b, err := banco.Abrir(filepath.Join(d, "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := cofre.Abrir(filepath.Join(d, "chave"), true)
	v, _ := versoes.Novo(filepath.Join(d, "repos"))
	m := motor.Novo(b, c, v)
	sv := &Servidor{M: m, Token: "tok"}
	h, err := sv.Manipulador()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	servidorDe[s.URL] = sv
	t.Cleanup(func() { s.Close(); m.Encerrar(time.Second); b.Close() })
	for _, q := range []error{SalvarUsuario(b, "adm", "senha-do-adm", "admin"), SalvarUsuario(b, "ler", "senha-do-ler", "leitura"),
		b.Definir("usuario", "bkp"), b.Definir("senha", c.Cifrar("SENHA-GLOBAL"))} {
		if q != nil {
			t.Fatal(q)
		}
	}
	b.Exec(`INSERT INTO proxies(id,nome,host,usuario,senha) VALUES(1,'px','127.0.0.1','u',?)`, c.Cifrar("SENHA-PROXY"))
	b.Exec(`INSERT INTO firewalls(id,nome,host,porta,grupo_id,proxy_id,usuario,senha,ativo) VALUES(1,'fw<b>','127.0.0.1',1,1,1,'eu',?,0)`, c.Cifrar("SENHA-PROPRIA"))
	for _, x := range []string{cfgA, strings.Replace(cfgA, `"A"`, `"B"`, 1)} {
		if _, _, err := m.Guardar(1, x, "teste", "ssh"); err != nil {
			t.Fatal(err)
		}
	}
	return s, b
}

func entrar(t *testing.T, s *httptest.Server, u string) *http.Client {
	j, _ := cookiejar.New(nil)
	c := &http.Client{Jar: j, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if u != "" {
		r, err := c.PostForm(s.URL+"/entrar", url.Values{"usuario": {u}, "senha": {"senha-do-" + u}})
		if err != nil || r.StatusCode != 303 {
			t.Fatal("login", err, r.StatusCode)
		}
	}
	return c
}

func pegar(t *testing.T, c *http.Client, u string) (int, string) {
	r, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

var telasLeitura = []string{"/", "/estado", "/buscar?q=hostname", "/firewalls/1", "/firewalls/1/versoes/1", "/firewalls/1/versoes/ultimo", "/firewalls/1/comparar?de=1&ate=2"}
var telasAdmin = []string{"/firewalls/1/versoes/1/baixar", "/firewalls/1/versoes/ultimo/baixar", "/firewalls/novo", "/firewalls/1/editar", "/proxies", "/proxies/novo", "/proxies/1/editar", "/grupos", "/ajustes"}
var acoes = []string{"/firewalls/novo", "/firewalls/1/editar", "/firewalls/1/excluir", "/firewalls/1/backup", "/firewalls/1/chave", "/backup-todos",
	"/proxies/novo", "/proxies/1/editar", "/proxies/1/excluir", "/proxies/1/chave", "/grupos", "/grupos/2/excluir", "/ajustes/credencial", "/ajustes/agenda", "/ajustes/api", "/ajustes/alertas", "/ajustes/usuarios", "/ajustes/usuarios/1/excluir"}

func TestAcesso(t *testing.T) {
	s, _ := montar(t)
	anon, ler, adm := entrar(t, s, ""), entrar(t, s, "ler"), entrar(t, s, "adm")
	for _, p := range append(append([]string{}, telasLeitura...), telasAdmin...) {
		if c, _ := pegar(t, anon, s.URL+p); c != 303 && c != 401 {
			t.Errorf("sem login %s: %d", p, c)
		}
		c, b := pegar(t, adm, s.URL+p)
		if c != 200 {
			t.Errorf("admin %s: %d", p, c)
		}
		for _, x := range []string{"SENHA-GLOBAL", "SENHA-PROXY", "SENHA-PROPRIA", "fw<b>"} {
			if strings.Contains(b, x) {
				t.Errorf("%s expõe %s", p, x)
			}
		}
		if strings.Contains(b, "SEGREDO") != strings.HasSuffix(p, "/baixar") {
			t.Errorf("%s: segredo da configuração fora do lugar", p)
		}
	}
	for _, p := range telasLeitura {
		if c, _ := pegar(t, ler, s.URL+p); c != 200 {
			t.Errorf("leitura %s: %d", p, c)
		}
	}
	for _, p := range telasAdmin {
		if c, _ := pegar(t, ler, s.URL+p); c != 403 {
			t.Errorf("leitura %s: %d", p, c)
		}
	}
	for _, p := range acoes {
		r, _ := ler.PostForm(s.URL+p, nil)
		if r.StatusCode != 403 {
			t.Errorf("leitura POST %s: %d", p, r.StatusCode)
		}
		r, _ = anon.PostForm(s.URL+p, nil)
		if r.StatusCode != 303 || r.Header.Get("Location") != "/entrar" {
			t.Errorf("sem login POST %s: %d", p, r.StatusCode)
		}
		q, _ := http.NewRequest("POST", s.URL+p, nil)
		q.Header.Set("Sec-Fetch-Site", "cross-site")
		if r, _ = adm.Do(q); r.StatusCode != 403 {
			t.Errorf("de outro site POST %s: %d", p, r.StatusCode)
		}
	}
	if _, b := pegar(t, adm, s.URL+"/firewalls/1/comparar?de=1&ate=2"); !strings.Contains(b, `class="mais"`) || !strings.Contains(b, "hostname &#34;B&#34;") {
		t.Error("comparação não mostra a mudança")
	}
	if _, b := pegar(t, adm, s.URL+"/buscar?q=HOSTNAME"); !strings.Contains(b, "config system global") {
		t.Error("busca não mostra o bloco")
	}
}

func TestInfo(t *testing.T) {
	s, b := montar(t)
	b.Exec(`UPDATE firewalls SET ativo=1`)
	for tk, quer := range map[string]int{"": 401, "x": 401, "tok": 200} {
		q, _ := http.NewRequest("GET", s.URL+"/info", nil)
		q.Header.Set("X-API-Token", tk)
		r, err := http.DefaultClient.Do(q)
		if err != nil || r.StatusCode != quer {
			t.Errorf("token %q: %v %v", tk, r.StatusCode, err)
		}
	}
}

func TestZabbix(t *testing.T) {
	s, b := montar(t)
	b.Exec(`UPDATE firewalls SET ativo=1,status='ok',ok_em=?,modelo='M'`, time.Now().Unix()-100)
	b.Exec(`INSERT INTO firewalls(id,nome,host,grupo_id) VALUES(2,'nunca','h',1)`)
	pedir := func(tk string) (int, string) {
		q, _ := http.NewRequest("GET", s.URL+"/zabbix", nil)
		q.Header.Set("X-API-Token", tk)
		r, err := http.DefaultClient.Do(q)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		x, _ := io.ReadAll(r.Body)
		return r.StatusCode, string(x)
	}
	if c, _ := pedir("x"); c != 401 {
		t.Error("sem token:", c)
	}
	_, x := pedir("tok")
	for _, quer := range []string{`"total":2`, `"em_dia":1`, `"atrasados":1`, `"sem_backup":1`, `"mudaram_24h":1`, `"situacao":1,"idade":10`, `"versoes":2`, `"nome":"nunca","grupo":"Sem grupo","situacao":0,"duracao_ms"`} {
		if !strings.Contains(x, quer) {
			t.Errorf("falta %s em %s", quer, x)
		}
	}
}

func TestLeituraNaoVeSNMP(t *testing.T) {
	s, _ := montar(t)
	c := "config system global\nend\nconfig system snmp community\n    edit 1\n        set name \"COMUNIDADE\"\n        config hosts\n            edit 1\n                set ip 10.9.9.9\n            next\n        end\n    next\nend\nconfig firewall policy\n    edit 1\n        set name \"regra\"\n    next\nend\n"
	m := servidorDe[s.URL].M
	if _, _, err := m.Guardar(1, c, "teste", "ssh"); err != nil {
		t.Fatal(err)
	}
	for u, quer := range map[string]bool{"adm": true, "ler": false} {
		cl := entrar(t, s, u)
		for _, p := range []string{"/firewalls/1/versoes/3", "/firewalls/1/versoes/ultimo", "/firewalls/1/comparar?de=2&ate=3", "/buscar?q=set+name"} {
			_, x := pegar(t, cl, s.URL+p)
			if strings.Contains(x, "COMUNIDADE") != quer || !strings.Contains(x, "regra") {
				t.Errorf("%s em %s", u, p)
			}
		}
	}
}

func TestRedes(t *testing.T) {
	r, err := Redes("192.0.2.0/24, 198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	s := &Servidor{Redes: r}
	for a, quer := range map[string]bool{"192.0.2.9:1": true, "[::ffff:192.0.2.9]:1": true, "198.51.100.7:1": true, "198.51.100.8:1": false, "127.0.0.1:1": true, "[2001:db8::1]:1": false} {
		if g := s.permitido(&http.Request{RemoteAddr: a}); g != quer {
			t.Errorf("%s: %v", a, g)
		}
	}
	if _, err := Redes("192.0.2.0/99"); err == nil {
		t.Error("aceitou rede inválida")
	}
}

func TestComandoDaAPI(t *testing.T) {
	s, _ := montar(t)
	c := entrar(t, s, "adm")
	post := func(v url.Values) int { r, _ := c.PostForm(s.URL+"/ajustes/api", v); return r.StatusCode }
	if n := post(url.Values{"nome": {`x" end`}}); n != 422 {
		t.Error("aceitou nome que quebra o comando", n)
	}
	if n := post(url.Values{"nome": {"svc"}, "origens": {"192.0.2.300"}}); n != 422 {
		t.Error("aceitou IP inválido", n)
	}
	if n := post(url.Values{"nome": {"svc"}, "origens": {"192.0.2.66\n192.0.2.10"}}); n != 303 {
		t.Error("salvar", n)
	}
	_, x := pegar(t, c, s.URL+"/firewalls/1/editar")
	for _, q := range []string{`edit "svc"`, "edit 1\n                set ipv4-trusthost 192.0.2.66 255", "edit 2\n                set ipv4-trusthost 192.0.2.10 255",
		`<span id="linha-proxy" >            edit 3`, `<span id="ip-proxy">127.0.0.1</span>`, "generate-key svc<"} {
		if !strings.Contains(html.UnescapeString(x), q) {
			t.Errorf("falta %q", q)
		}
	}
}

func TestFirewallPelaAPI(t *testing.T) {
	s, b := montar(t)
	c := entrar(t, s, "adm")
	post := func(p string, v url.Values) int { r, _ := c.PostForm(s.URL+p, v); return r.StatusCode }
	fw := url.Values{"nome": {"api"}, "host": {"127.0.0.1"}, "porta": {"22"}, "porta_api": {"1"}, "grupo": {"1"}, "proxy": {"0"}, "metodo": {"api"}}
	if n := post("/firewalls/novo", fw); n != 422 {
		t.Error("aceitou API sem token", n)
	}
	fw.Set("token", "TOKEN-SECRETO")
	if n := post("/firewalls/novo", fw); n != 303 {
		t.Fatal("cadastro", n)
	}
	f, _ := b.Firewall(2)
	if f.Metodo != "api" || f.PortaAPI != 1 || f.Token == "" || strings.Contains(f.Token, "SECRETO") {
		t.Errorf("gravou %+v", f)
	}
	if _, x := pegar(t, c, s.URL+"/firewalls/2/editar"); strings.Contains(x, "TOKEN-SECRETO") {
		t.Error("o token aparece na tela")
	}
	fw.Del("token")
	fw.Set("nome", "api2")
	if n := post("/firewalls/2/editar", fw); n != 303 {
		t.Error("deveria manter o token", n)
	}
	fw.Set("host", "192.0.2.99")
	if n := post("/firewalls/2/editar", fw); n != 422 {
		t.Error("mandaria o token guardado a outro endereço", n)
	}
}

func TestLoginBloqueia(t *testing.T) {
	s, _ := montar(t)
	c := entrar(t, s, "")
	cod := 0
	for range 7 {
		r, _ := c.PostForm(s.URL+"/entrar", url.Values{"usuario": {"adm"}, "senha": {"errada"}})
		cod = r.StatusCode
	}
	if cod != 429 {
		t.Errorf("sétima tentativa: %d", cod)
	}
}

func TestFormularios(t *testing.T) {
	s, b := montar(t)
	c := entrar(t, s, "adm")
	post := func(p string, v url.Values) int { r, _ := c.PostForm(s.URL+p, v); return r.StatusCode }
	fw := url.Values{"nome": {"novo"}, "host": {"127.0.0.1"}, "porta": {"1"}, "grupo": {"1"}, "proxy": {"0"}, "credencial": {"propria"}, "usuario": {"u"}}
	if n := post("/firewalls/novo", fw); n != 422 {
		t.Error("aceitou credencial própria sem senha", n)
	}
	fw.Set("senha", "abc")
	if n := post("/firewalls/novo", fw); n != 303 {
		t.Error("cadastro", n)
	}
	f, _ := b.Firewall(2)
	fw.Del("senha")
	fw.Set("nome", "renomeado")
	post("/firewalls/2/editar", fw)
	g, _ := b.Firewall(2)
	if g.Nome != "renomeado" || g.Senha != f.Senha {
		t.Error("senha em branco deveria manter a atual")
	}
	fw.Set("credencial", "padrao")
	post("/firewalls/2/editar", fw)
	if g, _ = b.Firewall(2); g.Senha != "" || g.Usuario != "" {
		t.Error("não voltou para a credencial padrão")
	}
	post("/grupos", url.Values{"nome": {"G"}})
	if n := post("/grupos", url.Values{"nome": {"G"}}); n != 422 {
		t.Error("grupo repetido", n)
	}
	if n := post("/proxies/1/excluir", nil); n != 422 {
		t.Error("excluiu proxy em uso", n)
	}
	if n := post("/firewalls/1/excluir", url.Values{"confirma": {"errado"}}); n != 422 {
		t.Error("excluiu sem confirmar", n)
	}
	if n := post("/firewalls/1/excluir", url.Values{"confirma": {"fw<b>"}}); n != 303 {
		t.Error("não excluiu", n)
	}
	if n := post("/ajustes/usuarios/1/excluir", nil); n != 422 {
		t.Error("excluiu a si mesmo", n)
	}
	al := url.Values{"modo": {"sempre"}, "hora": {"08:30"}, "url": {"127.0.0.1:1/send/text/"}, "destinos": {"(11) 90000-0000\n551133334444"}}
	if n := post("/ajustes/alertas", al); n != 422 {
		t.Error("ligou aviso sem chave", n)
	}
	al.Set("chave", "SEGREDO-EVO")
	if n := post("/ajustes/alertas", al); n != 303 {
		t.Error("avisos", n)
	}
	if k, _ := b.Config(); strings.Join(k.AlertaDestinos, " ") != "5511900000000 551133334444" {
		t.Error("números", k.AlertaDestinos)
	}
	if k, _ := b.Config(); k.AlertaURL != "http://127.0.0.1:1" {
		t.Error("endereço base", k.AlertaURL)
	}
	if _, x := pegar(t, c, s.URL+"/ajustes"); strings.Contains(x, "SEGREDO-EVO") {
		t.Error("a chave aparece na tela")
	}
	al.Del("chave")
	al.Set("url", "http://outro.exemplo/x")
	if n := post("/ajustes/alertas", al); n != 422 {
		t.Error("mandaria a chave guardada a outro endereço", n)
	}
	hora := time.Now().Format("15:04")
	post("/ajustes/agenda", url.Values{"hora": {hora}, "simultaneos": {"5"}, "ativa": {"1"}})
	if k, _ := b.Config(); !k.AgendaAtiva || k.Simultaneos != 5 || k.UltimaAgenda == "" {
		t.Errorf("agenda: %+v", k)
	}
}
