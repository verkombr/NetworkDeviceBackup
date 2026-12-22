package motor

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/cofre"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/simulador"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/versoes"
)

func novo(t *testing.T) *Motor {
	t.Helper()
	d := t.TempDir()
	b, err := banco.Abrir(filepath.Join(d, "ndb.db"))
	if err != nil {
		t.Fatal(err)
	}
	c, err := cofre.Abrir(filepath.Join(d, "chave"), true)
	if err != nil {
		t.Fatal(err)
	}
	v, err := versoes.Novo(filepath.Join(d, "repos"))
	if err != nil {
		t.Fatal(err)
	}
	m := Novo(b, c, v)
	m.Pausas = []time.Duration{10 * time.Millisecond, 10 * time.Millisecond}
	m.Limites.Silencio = 3 * time.Second
	m.Limites.Login = 5 * time.Second
	b.Definir("usuario", "backup")
	b.Definir("senha", c.Cifrar("s3nh@"))
	t.Cleanup(func() { m.Encerrar(5 * time.Second); b.Close() })
	return m
}

func (m *Motor) por(t *testing.T, f *simulador.Fortigate, proxy int64) int64 {
	t.Helper()
	f.Usuario, f.Senha = "backup", "s3nh@"
	if f.Nome == "" {
		f.Nome = "FW-TESTE"
	}
	if err := f.Iniciar(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.Fechar)
	h, p := f.Endereco()
	var px any
	if proxy != 0 {
		px = proxy
	}
	r, err := m.B.Exec(`INSERT INTO firewalls(nome,host,porta,grupo_id,proxy_id) VALUES(?,?,?,1,?)`, f.Nome, h, p, px)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := r.LastInsertId()
	return id
}

func (m *Motor) rodar(t *testing.T, id int64) banco.Firewall {
	t.Helper()
	m.Enfileirar(id, "teste")
	m.wg.Wait()
	f, err := m.B.Firewall(id)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPerfisDeFortigate(t *testing.T) {
	for nome, f := range map[string]*simulador.Fortigate{
		"paginado":        {Regras: 300},
		"sem paginacao":   {Regras: 300, Modo: "standard"},
		"vdom":            {Regras: 300, Vdom: true},
		"antigo":          {Regras: 300, Antigo: true},
		"aviso de login":  {Regras: 300, Aviso: true},
		"so leitura":      {Regras: 300, SoLeitura: true},
		"vdom so leitura": {Regras: 300, SoLeitura: true, Vdom: true},
		"lento":           {Regras: 50, Atraso: 700 * time.Millisecond},
		"cai uma vez":     {Regras: 50, FalharVezes: 1},
		"grande":          {Regras: 20000, Modo: "standard"},
	} {
		t.Run(nome, func(t *testing.T) {
			m := novo(t)
			modo := f.Modo
			if modo == "" {
				modo = "more"
			}
			id := m.por(t, f, 0)
			r := m.rodar(t, id)
			if r.Status != banco.OK {
				t.Fatalf("status %q: %s", r.Status, r.Mensagem)
			}
			if r.Modelo != "FortiGate-60F" || r.Serial != "FGT60FTK00000001" || !strings.HasPrefix(r.Versao, "7.2.8") {
				t.Errorf("inventário: %q %q %q", r.Modelo, r.Versao, r.Serial)
			}
			c, err := m.V.LerUltimo(id)
			if err != nil {
				t.Fatal(err)
			}
			// O arquivo tem que ser igual ao original, fora o que o FortiOS sorteia.
			if a, b := mascarar(c), mascarar(f.Configuracao()); a != b {
				t.Fatalf("configuração diferente da original: %d x %d bytes", len(a), len(b))
			}
			if f.ModoAtual() != modo {
				t.Errorf("paginação ficou em %q, era %q", f.ModoAtual(), modo)
			}
			if n := f.Escrita.Load(); n != 0 {
				t.Errorf("%d comandos inesperados", n)
			}
			// Só mudou o sal das senhas: não pode nascer versão.
			if r := m.rodar(t, id); r.Mensagem != "Sem mudanças" {
				t.Errorf("segunda rodada: %q", r.Mensagem)
			}
			f.Mudar("    edit 99999\n        set name \"nova\"\n    next\n")
			if r := m.rodar(t, id); r.Mensagem != "Nova versão: +3 −0 linhas" {
				t.Errorf("mudança: %q", r.Mensagem)
			}
			if vs, _ := m.B.Versoes(id); len(vs) != 2 {
				t.Errorf("%d versões, esperava 2", len(vs))
			}
			if err := m.V.Verificar(id); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestFalhas(t *testing.T) {
	for nome, c := range map[string]struct {
		f    *simulador.Fortigate
		quer string
	}{
		"cortado":  {&simulador.Fortigate{Regras: 300, Cortar: true}, "encerrou a conexão"},
		"truncado": {&simulador.Fortigate{Regras: 300, Truncar: true}, "incompleta"},
	} {
		t.Run(nome, func(t *testing.T) {
			m := novo(t)
			id := m.por(t, c.f, 0)
			r := m.rodar(t, id)
			if r.Status != banco.Falha || !strings.Contains(r.Mensagem, c.quer) {
				t.Fatalf("%q: %q", r.Status, r.Mensagem)
			}
			if vs, _ := m.B.Versoes(id); len(vs) != 0 || r.OkEm != 0 {
				t.Error("backup ruim foi guardado")
			}
		})
	}
	t.Run("senha errada nao insiste", func(t *testing.T) {
		m := novo(t)
		f := &simulador.Fortigate{Regras: 1}
		id := m.por(t, f, 0)
		m.B.Definir("senha", m.C.Cifrar("outra"))
		r := m.rodar(t, id)
		if !strings.Contains(r.Mensagem, "recusados") || f.Logins.Load() != 1 {
			t.Fatalf("%q, %d logins", r.Mensagem, f.Logins.Load())
		}
	})
	t.Run("chave trocada", func(t *testing.T) {
		m := novo(t)
		f := &simulador.Fortigate{Regras: 1}
		id := m.por(t, f, 0)
		m.rodar(t, id)
		n := f.Logins.Load()
		f.TrocarChave()
		r := m.rodar(t, id)
		if r.Status != banco.Falha || r.ChaveNova == "" || f.Logins.Load() != n {
			t.Fatalf("%q %q; senha enviada %d vezes", r.Mensagem, r.ChaveNova, f.Logins.Load()-n)
		}
		m.B.Exec(`UPDATE firewalls SET chaves=? WHERE id=?`, banco.Texto(append(r.Chaves, r.ChaveNova)), id)
		if r = m.rodar(t, id); r.Status != banco.OK || r.ChaveNova != "" {
			t.Fatalf("depois de aceitar: %q", r.Mensagem)
		}
	})
	t.Run("encolheu", func(t *testing.T) {
		m := novo(t)
		f := &simulador.Fortigate{Regras: 500}
		id := m.por(t, f, 0)
		m.rodar(t, id)
		f.Regras = 10
		if r := m.rodar(t, id); r.Status != banco.Alerta {
			t.Fatalf("%q %q", r.Status, r.Mensagem)
		}
	})
}

func TestProxyEConcorrencia(t *testing.T) {
	m := novo(t)
	p := &simulador.Proxy{Usuario: "zbx", Senha: "p"}
	if err := p.Iniciar(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Fechar)
	h, porta := p.Endereco()
	r, err := m.B.Exec(`INSERT INTO proxies(nome,host,porta,usuario,senha,simultaneos) VALUES('px',?,?,'zbx',?,3)`, h, porta, m.C.Cifrar("p"))
	if err != nil {
		t.Fatal(err)
	}
	px, _ := r.LastInsertId()
	for i := range 40 {
		var via int64
		if i%2 == 0 {
			via = px
		}
		m.por(t, &simulador.Fortigate{Nome: "FW-" + strings.Repeat("x", i+1), Regras: 200, Antigo: i%3 == 0}, via)
	}
	if n, _ := m.EnfileirarTodos("teste"); n != 40 {
		t.Fatalf("%d na fila", n)
	}
	if n, _ := m.EnfileirarTodos("teste"); n != 0 {
		t.Errorf("%d duplicados na fila", n)
	}
	m.wg.Wait()
	l, _ := m.B.Firewalls("")
	for _, f := range l {
		if f.Status != banco.OK {
			t.Errorf("%s: %s", f.Nome, f.Mensagem)
		}
		if vs, _ := m.B.Versoes(f.ID); len(vs) != 1 {
			t.Errorf("%s: %d versões", f.Nome, len(vs))
		} else if _, err := m.V.Ler(f.ID, vs[0].Hash); err != nil {
			t.Error(err)
		}
	}
	if p.MaxSim.Load() > 3 {
		t.Errorf("proxy teve %d conexões ao mesmo tempo", p.MaxSim.Load())
	}
	if e := m.Estados(); len(e) != 0 {
		t.Errorf("sobrou na fila: %v", e)
	}
}

func TestAgenda(t *testing.T) {
	m := novo(t)
	dia := time.Date(2026, 1, 10, 1, 59, 0, 0, time.Local)
	if m.verificarAgenda(dia.Add(time.Hour)) {
		t.Error("rodou desligada")
	}
	m.B.Definir("agenda_ativa", "1")
	for _, c := range []struct {
		em   time.Duration
		quer bool
	}{{0, false}, {time.Minute, true}, {2 * time.Minute, false}, {24 * time.Hour, false}, {30 * time.Hour, true}} {
		if g := m.verificarAgenda(dia.Add(c.em)); g != c.quer {
			t.Errorf("em +%s: %v", c.em, g)
		}
	}
}
