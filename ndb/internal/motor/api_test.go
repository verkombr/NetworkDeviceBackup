package motor

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/simulador"
)

func (m *Motor) porAPI(t *testing.T, a *simulador.API, token string, proxy any) int64 {
	t.Helper()
	if a.F == nil {
		a.F = &simulador.Fortigate{Nome: "FW-API", Regras: 200}
	}
	a.Token = "tok"
	h, p := a.Iniciar()
	t.Cleanup(a.Fechar)
	r, err := m.B.Exec(`INSERT INTO firewalls(nome,host,grupo_id,proxy_id,metodo,porta_api,token) VALUES('FW-API',?,1,?,'api',?,?)`, h, proxy, p, m.C.Cifrar(token))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	return id
}

func TestAPI(t *testing.T) {
	m := novo(t)
	p := &simulador.Proxy{Usuario: "zbx", Senha: "p"}
	p.Iniciar()
	t.Cleanup(p.Fechar)
	h, porta := p.Endereco()
	m.B.Exec(`INSERT INTO proxies(id,nome,host,porta,usuario,senha) VALUES(1,'px',?,?,'zbx',?)`, h, porta, m.C.Cifrar("p"))
	for _, c := range []struct {
		nome  string
		a     *simulador.API
		proxy any
	}{
		{"7.2 com GET", &simulador.API{Versao: "v7.2.8"}, nil},
		{"7.6 com POST", &simulador.API{Versao: "v7.6.2", SoPost: true}, nil},
		{"7.4 que ainda usa GET", &simulador.API{Versao: "v7.4.1"}, nil},
		{"por proxy", &simulador.API{Versao: "v7.2.8"}, 1},
	} {
		t.Run(c.nome, func(t *testing.T) {
			id := m.porAPI(t, c.a, "tok", c.proxy)
			f := m.rodar(t, id)
			if f.Status != banco.OK || f.Modelo != "FortiGate-60F" || !strings.HasPrefix(f.Versao, c.a.Versao[1:]+" build") {
				t.Fatalf("%q %q %q", f.Mensagem, f.Modelo, f.Versao)
			}
			x, _ := m.V.LerUltimo(id)
			if mascarar(x) != mascarar(c.a.F.Configuracao()) {
				t.Error("configuração diferente da original")
			}
			if f = m.rodar(t, id); f.Mensagem != "Sem mudanças" {
				t.Error(f.Mensagem)
			}
		})
	}
	if p.MaxSim.Load() == 0 {
		t.Error("não passou pelo proxy")
	}
}

func TestAPIFalhas(t *testing.T) {
	for nome, c := range map[string]struct {
		a       *simulador.API
		token   string
		quer    string
		pedidos int32
	}{
		"token errado":  {&simulador.API{Versao: "v7.2.8"}, "x", "Token recusado", 1},
		"sem permissao": {&simulador.API{Versao: "v7.2.8", Negar: 403}, "tok", "super_admin", 2},
		"truncado":      {&simulador.API{Versao: "v7.2.8", F: &simulador.Fortigate{Regras: 50, Truncar: true}}, "tok", "incompleta", 6},
		"cortado":       {&simulador.API{Versao: "v7.2.8", F: &simulador.Fortigate{Regras: 50, Cortar: true}}, "tok", "interrompeu", 6},
	} {
		t.Run(nome, func(t *testing.T) {
			m := novo(t)
			id := m.porAPI(t, c.a, c.token, nil)
			f := m.rodar(t, id)
			if f.Status != banco.Falha || !strings.Contains(f.Mensagem, c.quer) || c.a.Pedidos.Load() != c.pedidos {
				t.Errorf("%q, %d pedidos", f.Mensagem, c.a.Pedidos.Load())
			}
			if v, _ := m.B.Versoes(id); len(v) != 0 {
				t.Error("guardou backup ruim")
			}
		})
	}
}

func TestMensagensDeRede(t *testing.T) {
	m := novo(t)
	p := &simulador.Proxy{Usuario: "zbx", Senha: "p"}
	p.Iniciar()
	t.Cleanup(p.Fechar)
	h, porta := p.Endereco()
	m.B.Exec(`INSERT INTO proxies(id,nome,host,porta,usuario,senha) VALUES(1,'px',?,?,'zbx',?),(2,'morto','127.0.0.1',1,'u',?)`, h, porta, m.C.Cifrar("p"), m.C.Cifrar("p"))
	for quer, px := range map[string]any{
		"conexão recusada em 127.0.0.1:1":                     nil,
		"proxy px não alcançou 127.0.0.1:1: conexão recusada": 1,
		"proxy morto: conexão recusada em 127.0.0.1:1":        2,
	} {
		for _, metodo := range []string{"ssh", "api"} {
			r, err := m.B.Exec(`INSERT INTO firewalls(nome,host,porta,porta_api,grupo_id,proxy_id,metodo,token) VALUES('F','127.0.0.1',1,1,1,?,?,?)`, px, metodo, m.C.Cifrar("t"))
			if err != nil {
				t.Fatal(err)
			}
			id, _ := r.LastInsertId()
			f := m.rodar(t, id)
			if g := strings.TrimPrefix(f.Mensagem, "API: "); g != quer {
				t.Errorf("%s: %q, esperava %q", metodo, f.Mensagem, quer)
			}
		}
	}
}

func TestTrocaDeSSHParaAPI(t *testing.T) {
	m := novo(t)
	f := &simulador.Fortigate{Nome: "FW-API", Regras: 200}
	id := m.por(t, f, 0)
	m.rodar(t, id)
	a := &simulador.API{F: f, Token: "tok", Versao: "v7.2.8"}
	h, p := a.Iniciar()
	defer a.Fechar()
	m.B.Exec(`UPDATE firewalls SET metodo='api',host=?,porta_api=?,token=? WHERE id=?`, h, p, m.C.Cifrar("tok"), id)
	f.Mudar("    edit 7777\n    next\n")
	r := m.rodar(t, id)
	if r.Status != banco.OK || r.Mensagem != "Primeira versão pela API" || len(r.Chaves) != 2 {
		t.Fatalf("%q %q %v", r.Status, r.Mensagem, r.Chaves)
	}
	// Certificado trocado: para antes de mandar o token.
	m.B.Exec(`UPDATE firewalls SET chaves=? WHERE id=?`, banco.Texto([]string{r.Chaves[0], "TLS SHA256:outro"}), id)
	n := a.Tokens.Load()
	if r = m.rodar(t, id); !strings.Contains(r.Mensagem, "certificado HTTPS") || a.Tokens.Load() != n || !strings.HasPrefix(r.ChaveNova, "TLS ") {
		t.Errorf("%q, token enviado %d vezes", r.Mensagem, a.Tokens.Load()-n)
	}
}

func TestBancoAntigo(t *testing.T) {
	d := filepath.Join(t.TempDir(), "x.db")
	b, err := banco.Abrir(d)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"ALTER TABLE firewalls DROP COLUMN metodo", "ALTER TABLE firewalls DROP COLUMN porta_api", "ALTER TABLE firewalls DROP COLUMN token",
		"ALTER TABLE versoes DROP COLUMN metodo", "INSERT INTO firewalls(nome,host,grupo_id) VALUES('velho','h',1)"} {
		if _, err := b.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	b.Close()
	for range 2 {
		if b, err = banco.Abrir(d); err != nil {
			t.Fatal(err)
		}
		if f, err := b.Firewall(1); err != nil || f.Metodo != "ssh" || f.PortaAPI != 443 {
			t.Fatal(f, err)
		}
		b.Close()
	}
}
