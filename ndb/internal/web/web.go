// Package web é a interface e a API de monitoramento.
package web

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/crypto/bcrypt"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/motor"
)

//go:embed static telas
var arquivos embed.FS

const (
	validadeSessao = 12 * time.Hour
)

type Servidor struct {
	M      *motor.Motor
	Token  string // acesso de leitura a /info
	Seguro bool   // cookies só por HTTPS
	Versao string
	Redes  []netip.Prefix // quem pode acessar; vazio = todos

	telas map[string]*template.Template
	mu    sync.Mutex
	erros map[string]tentativas
}

type tentativas struct {
	n   int
	ate time.Time
}

type usuario struct {
	ID          int64
	Nome, Papel string
}

func (u usuario) Admin() bool { return u.Papel == "admin" }

type pagina struct {
	Titulo, Secao string
	U             usuario
	Aviso, Erro   string
	Versao        string
	D             any
}

type rota func(w http.ResponseWriter, r *http.Request, u usuario) error

type erroHTTP struct {
	cod int
	msg string
}

func (e erroHTTP) Error() string { return e.msg }

var naoExiste = erroHTTP{404, "Este item não existe mais."}

func (s *Servidor) Manipulador() (http.Handler, error) {
	s.erros = map[string]tentativas{}
	s.telas = map[string]*template.Template{}
	ns, err := fs.Glob(arquivos, "telas/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range ns {
		if n == "telas/base.html" {
			continue
		}
		t, err := template.New("base.html").Funcs(funcoes).ParseFS(arquivos, "telas/base.html", n)
		if err != nil {
			return nil, err
		}
		s.telas[strings.TrimSuffix(strings.TrimPrefix(n, "telas/"), ".html")] = t
	}
	x := http.NewServeMux()
	x.Handle("GET /static/", http.FileServerFS(arquivos))
	x.HandleFunc("GET /saude", func(w http.ResponseWriter, r *http.Request) {
		if err := s.M.B.PingContext(r.Context()); err != nil {
			http.Error(w, "banco indisponível", 503)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	x.HandleFunc("GET /info", s.info)
	x.HandleFunc("GET /zabbix", s.zabbix)
	x.HandleFunc("GET /entrar", s.entrarTela)
	x.HandleFunc("POST /entrar", s.entrar)
	x.HandleFunc("POST /sair", s.sair)
	ver := func(p string, f rota) { x.HandleFunc(p, s.com(false, f)) }
	adm := func(p string, f rota) { x.HandleFunc(p, s.com(true, f)) }

	ver("GET /{$}", s.painel)
	ver("GET /estado", s.estado)
	ver("GET /buscar", s.buscar)
	ver("GET /firewalls/{id}", s.firewall)
	ver("GET /firewalls/{id}/versoes/{v}", s.verVersao)
	ver("GET /firewalls/{id}/comparar", s.comparar)
	adm("GET /firewalls/{id}/versoes/{v}/baixar", s.baixar)
	adm("GET /firewalls/novo", s.editarFirewall)
	adm("GET /firewalls/{id}/editar", s.editarFirewall)
	adm("POST /firewalls/novo", s.salvarFirewall)
	adm("POST /firewalls/{id}/editar", s.salvarFirewall)
	adm("POST /firewalls/{id}/excluir", s.excluirFirewall)
	adm("POST /firewalls/{id}/backup", s.fazerBackup)
	adm("POST /firewalls/{id}/chave", s.aceitarChave("firewalls"))
	adm("POST /backup-todos", s.backupTodos)
	adm("GET /proxies", s.proxies)
	adm("GET /proxies/novo", s.editarProxy)
	adm("GET /proxies/{id}/editar", s.editarProxy)
	adm("POST /proxies/novo", s.salvarProxy)
	adm("POST /proxies/{id}/editar", s.salvarProxy)
	adm("POST /proxies/{id}/excluir", s.excluirProxy)
	adm("POST /proxies/{id}/chave", s.aceitarChave("proxies"))
	adm("GET /grupos", s.grupos)
	adm("POST /grupos", s.salvarGrupo)
	adm("POST /grupos/{id}/excluir", s.excluirGrupo)
	adm("GET /ajustes", s.ajustes)
	adm("POST /ajustes/credencial", s.salvarCredencial)
	adm("POST /ajustes/api", s.salvarAPI)
	adm("POST /ajustes/agenda", s.salvarAgenda)
	adm("POST /ajustes/alertas", s.salvarAlertas)
	adm("POST /ajustes/usuarios", s.salvarUsuario)
	adm("POST /ajustes/usuarios/{id}/excluir", s.excluirUsuario)

	h := http.NewCrossOriginProtection().Handler(x)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := w.Header()
		c.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("Referrer-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/static/") {
			c.Set("Cache-Control", "public, max-age=3600")
		} else {
			c.Set("Cache-Control", "no-store")
		}
		if !s.permitido(r) {
			slog.Warn("acesso fora de NDB_REDES", "ip", ip(r))
			http.Error(w, "Acesso negado", 403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		h.ServeHTTP(w, r)
	}), nil
}

func (s *Servidor) permitido(r *http.Request) bool {
	if len(s.Redes) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip(r))
	if err != nil {
		return false
	}
	a = a.Unmap()
	return a.IsLoopback() || slices.ContainsFunc(s.Redes, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Redes lê uma lista como "192.0.2.0/24, 198.51.100.7".
func Redes(t string) (r []netip.Prefix, err error) {
	for _, x := range strings.FieldsFunc(t, func(c rune) bool { return c == ',' || c == ' ' }) {
		if !strings.Contains(x, "/") {
			a, err := netip.ParseAddr(x)
			if err != nil {
				return nil, fmt.Errorf("NDB_REDES: %q não é um IP ou rede", x)
			}
			r = append(r, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(x)
		if err != nil {
			return nil, fmt.Errorf("NDB_REDES: %q não é um IP ou rede", x)
		}
		r = append(r, p.Masked())
	}
	return r, nil
}

func resumo(t string) string { h := sha256.Sum256([]byte(t)); return hex.EncodeToString(h[:]) }

func (s *Servidor) quem(r *http.Request) (u usuario, ok bool) {
	c, err := r.Cookie("ndb")
	if err != nil {
		return
	}
	err = s.M.B.QueryRow(`SELECT u.id,u.nome,u.papel FROM sessoes s JOIN usuarios u ON u.id=s.usuario_id WHERE s.token=? AND s.expira>?`,
		resumo(c.Value), time.Now().Unix()).Scan(&u.ID, &u.Nome, &u.Papel)
	return u, err == nil
}

func (s *Servidor) com(admin bool, f rota) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if e := recover(); e != nil {
				slog.Error("erro interno", "rota", r.URL.Path, "erro", e, "pilha", string(debug.Stack()))
				http.Error(w, "Erro interno. Veja o log do serviço.", 500)
			}
		}()
		u, ok := s.quem(r)
		if !ok {
			if r.URL.Path == "/estado" {
				http.Error(w, "sessão encerrada", 401)
				return
			}
			http.Redirect(w, r, "/entrar", http.StatusSeeOther)
			return
		}
		var err error = erroHTTP{403, "Seu usuário é só de leitura."}
		if !admin || u.Admin() {
			err = f(w, r, u)
		}
		if err == nil {
			return
		}
		he, ok := err.(erroHTTP)
		if !ok {
			slog.Error("rota falhou", "rota", r.URL.Path, "erro", err)
			he = erroHTTP{500, "Não foi possível concluir. Veja o log do serviço."}
		}
		s.mostrar(w, he.cod, "erro", pagina{Titulo: "Não deu certo", U: u, Erro: he.msg})
	}
}

func (s *Servidor) mostrar(w http.ResponseWriter, cod int, nome string, p pagina) error {
	p.Versao = s.Versao
	var b bytes.Buffer
	if err := s.telas[nome].ExecuteTemplate(&b, "base.html", p); err != nil {
		slog.Error("tela", "nome", nome, "erro", err)
		http.Error(w, "Erro ao montar a tela.", 500)
		return nil
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(cod)
	b.WriteTo(w)
	return nil
}

func ip(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Servidor) entrarTela(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.quem(r); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.telaLogin(w, 200, "")
}

func (s *Servidor) telaLogin(w http.ResponseWriter, cod int, erro string) {
	var n int
	s.M.B.QueryRow(`SELECT count(*) FROM usuarios`).Scan(&n)
	s.mostrar(w, cod, "entrar", pagina{Titulo: "Entrar", Erro: erro, D: n == 0})
}

var hashFalso, _ = bcrypt.GenerateFromPassword([]byte("nao-e-senha"), 11)

func (s *Servidor) entrar(w http.ResponseWriter, r *http.Request) {
	quem := ip(r)
	s.mu.Lock()
	t := s.erros[quem]
	if t.n > 0 && time.Now().After(t.ate) {
		t = tentativas{}
		delete(s.erros, quem)
	}
	if t.n < 6 {
		if len(s.erros) > 10000 {
			clear(s.erros)
		}
		s.erros[quem] = tentativas{t.n + 1, time.Now().Add(5 * time.Minute)}
	}
	s.mu.Unlock()
	if t.n >= 6 {
		s.telaLogin(w, 429, "Muitas tentativas. Espere 5 minutos e tente de novo.")
		return
	}
	nome := strings.TrimSpace(r.FormValue("usuario"))
	var u usuario
	hash := string(hashFalso)
	err := s.M.B.QueryRow(`SELECT id,nome,hash FROM usuarios WHERE nome=?`, nome).Scan(&u.ID, &u.Nome, &hash)
	if e := bcrypt.CompareHashAndPassword([]byte(hash), []byte(r.FormValue("senha"))); err != nil || e != nil {
		slog.Warn("login recusado", "ip", quem)
		s.telaLogin(w, 401, "Usuário ou senha incorretos.")
		return
	}
	s.mu.Lock()
	delete(s.erros, quem)
	s.mu.Unlock()
	tk := rand.Text() + rand.Text()
	if _, err := s.M.B.Exec(`INSERT INTO sessoes VALUES(?,?,?)`, resumo(tk), u.ID, time.Now().Add(validadeSessao).Unix()); err != nil {
		slog.Error("sessão", "erro", err)
		s.telaLogin(w, 500, "Não foi possível entrar. Veja o log do serviço.")
		return
	}
	s.M.B.Auditar(u.Nome, "Entrou, de "+quem)
	http.SetCookie(w, &http.Cookie{Name: "ndb", Value: tk, Path: "/", HttpOnly: true, Secure: s.Seguro, SameSite: http.SameSiteLaxMode, MaxAge: int(validadeSessao.Seconds())})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Servidor) sair(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("ndb"); err == nil {
		s.M.B.Exec(`DELETE FROM sessoes WHERE token=?`, resumo(c.Value))
	}
	http.SetCookie(w, &http.Cookie{Name: "ndb", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/entrar", http.StatusSeeOther)
}

func (s *Servidor) tokenOK(w http.ResponseWriter, r *http.Request) bool {
	if s.Token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-API-Token")), []byte(s.Token)) != 1 {
		http.Error(w, "token inválido", 401)
		return false
	}
	return true
}

// info mantém o formato do /info da v1 para o Zabbix só precisar trocar o endereço.
func (s *Servidor) info(w http.ResponseWriter, r *http.Request) {
	if !s.tokenOK(w, r) {
		return
	}
	l, err := s.M.B.Firewalls("")
	if err != nil {
		http.Error(w, "banco indisponível", 503)
		return
	}
	type item struct {
		Host       string `json:"host"`
		Group      string `json:"group"`
		IP         string `json:"ip"`
		Status     string `json:"status"`
		LastUpdate string `json:"last_update"`
		Message    string `json:"message"`
		Stale      bool   `json:"stale"`
		Age        int64  `json:"age_seconds"`
	}
	res := []item{}
	for _, f := range l {
		if !f.Ativo {
			continue
		}
		i := item{f.Nome, f.Grupo, f.Host, map[string]string{banco.OK: "Success", banco.Alerta: "Warning", banco.Falha: "Fail"}[f.Status], "Never", f.Mensagem, atrasado(f), -1}
		if i.Status == "" {
			i.Status = "Pending"
		}
		if f.OkEm > 0 {
			i.LastUpdate = time.Unix(f.OkEm, 0).Format("2006-01-02 15:04:05")
			i.Age = time.Now().Unix() - f.OkEm
		}
		res = append(res, i)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(res)
}

func atrasado(f banco.Firewall) bool { return f.Atrasado() }

var funcoes = template.FuncMap{
	"linhas": func(l []string) string { return strings.Join(l, "\n") },
	"maiuscula": func(s string) string {
		r := []rune(s)
		if len(r) > 0 {
			r[0] = unicode.ToUpper(r[0])
		}
		return string(r)
	},
	"data": func(t int64) string {
		if t == 0 {
			return "nunca"
		}
		return time.Unix(t, 0).Format("02/01/2006 15:04")
	},
	"ha": func(t int64) string {
		if t == 0 {
			return "nunca"
		}
		d := time.Since(time.Unix(t, 0))
		switch {
		case d < time.Minute:
			return "agora"
		case d < time.Hour:
			return fmt.Sprintf("há %d min", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("há %d h", int(d.Hours()))
		}
		return fmt.Sprintf("há %d dias", int(d.Hours()/24))
	},
	"dur":      func(ms int64) string { return strings.Replace(fmt.Sprintf("%.1f s", float64(ms)/1000), ".", ",", 1) },
	"kb":       func(n int64) string { return fmt.Sprintf("%d KB", (n+1023)/1024) },
	"situacao": situacao,
	"soma":     func(a, b int) int { return a + b },
	"ipOu": func(h string) string {
		if a, err := netip.ParseAddr(h); err == nil && a.Is4() {
			return h
		}
		return "IP-DO-PROXY"
	},
	"rotulo": func(s string) string {
		return map[string]string{"ok": "Em dia", "falha": "Falhou", "alerta": "Conferir", "novo": "Sem backup", "atrasado": "Atrasado",
			"pausado": "Pausado", "fila": "Na fila", "rodando": "Fazendo backup"}[s]
	},
}
