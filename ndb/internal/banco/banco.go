// Package banco guarda cadastro, execuções e índice de versões em SQLite.
package banco

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type Banco struct{ *sql.DB }

const esquema = `
CREATE TABLE IF NOT EXISTS usuarios(
 id INTEGER PRIMARY KEY, nome TEXT NOT NULL UNIQUE COLLATE NOCASE, hash TEXT NOT NULL,
 papel TEXT NOT NULL CHECK(papel IN('admin','leitura')), criado INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS sessoes(
 token TEXT PRIMARY KEY, usuario_id INTEGER NOT NULL REFERENCES usuarios(id) ON DELETE CASCADE, expira INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS grupos(id INTEGER PRIMARY KEY, nome TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS proxies(
 id INTEGER PRIMARY KEY, v1_id INTEGER UNIQUE, nome TEXT NOT NULL UNIQUE, host TEXT NOT NULL, porta INTEGER NOT NULL DEFAULT 22,
 usuario TEXT NOT NULL, senha TEXT NOT NULL, simultaneos INTEGER NOT NULL DEFAULT 3, chaves TEXT NOT NULL DEFAULT '[]', chave_nova TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS firewalls(
 id INTEGER PRIMARY KEY, v1_id INTEGER UNIQUE, nome TEXT NOT NULL, host TEXT NOT NULL, porta INTEGER NOT NULL DEFAULT 22,
 grupo_id INTEGER NOT NULL REFERENCES grupos(id), proxy_id INTEGER REFERENCES proxies(id),
 usuario TEXT NOT NULL DEFAULT '', senha TEXT NOT NULL DEFAULT '', ativo INTEGER NOT NULL DEFAULT 1,
 chaves TEXT NOT NULL DEFAULT '[]', chave_nova TEXT NOT NULL DEFAULT '',
 status TEXT NOT NULL DEFAULT '', mensagem TEXT NOT NULL DEFAULT '', tentado INTEGER NOT NULL DEFAULT 0, ok_em INTEGER NOT NULL DEFAULT 0,
 duracao INTEGER NOT NULL DEFAULT 0, modelo TEXT NOT NULL DEFAULT '', versao TEXT NOT NULL DEFAULT '', serial TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS versoes(
 id INTEGER PRIMARY KEY, firewall_id INTEGER NOT NULL REFERENCES firewalls(id) ON DELETE CASCADE,
 hash TEXT NOT NULL, mascara TEXT NOT NULL, quando INTEGER NOT NULL, tamanho INTEGER NOT NULL,
 mais INTEGER NOT NULL DEFAULT 0, menos INTEGER NOT NULL DEFAULT 0, origem TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS versoes_fw ON versoes(firewall_id, quando);
CREATE TABLE IF NOT EXISTS execucoes(
 id INTEGER PRIMARY KEY, firewall_id INTEGER NOT NULL REFERENCES firewalls(id) ON DELETE CASCADE,
 quando INTEGER NOT NULL, duracao INTEGER NOT NULL, status TEXT NOT NULL, mensagem TEXT NOT NULL, origem TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS execucoes_fw ON execucoes(firewall_id, quando);
CREATE INDEX IF NOT EXISTS execucoes_q ON execucoes(quando);
CREATE TABLE IF NOT EXISTS config(chave TEXT PRIMARY KEY, valor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auditoria(id INTEGER PRIMARY KEY, quando INTEGER NOT NULL, usuario TEXT NOT NULL, acao TEXT NOT NULL);
`

func Abrir(caminho string) (*Banco, error) {
	f, err := os.OpenFile(caminho, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: caminho}).EscapedPath()+"?_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=15000&_foreign_keys=on&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	if _, err := db.Exec(esquema); err != nil {
		db.Close()
		return nil, fmt.Errorf("banco de dados: %w", err)
	}
	if err := migrar(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("atualizando o banco de dados: %w", err)
	}
	if _, err := db.Exec(`INSERT OR IGNORE INTO grupos(id,nome) VALUES(1,'Sem grupo')`); err != nil {
		db.Close()
		return nil, err
	}
	return &Banco{db}, nil
}

// migrar acrescenta colunas que não existiam em versões anteriores.
func migrar(db *sql.DB) error {
	for _, c := range [][3]string{
		{"firewalls", "metodo", "TEXT NOT NULL DEFAULT 'ssh'"},
		{"firewalls", "porta_api", "INTEGER NOT NULL DEFAULT 443"},
		{"firewalls", "token", "TEXT NOT NULL DEFAULT ''"},
		{"versoes", "metodo", "TEXT NOT NULL DEFAULT 'ssh'"},
	} {
		var n int
		if err := db.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name=?`, c[0], c[1]).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := db.Exec("ALTER TABLE " + c[0] + " ADD COLUMN " + c[1] + " " + c[2]); err != nil {
				return err
			}
		}
	}
	return nil
}

// Formas de coleta.
const (
	SSH = "ssh"
	API = "api"
)

// Estados gravados de um firewall.
const (
	OK     = "ok"
	Alerta = "alerta"
	Falha  = "falha"
)

type Proxy struct {
	ID          int64
	Nome, Host  string
	Porta       int
	Usuario     string
	Senha       string // cifrada
	Simultaneos int
	Chaves      []string
	ChaveNova   string
	Firewalls   int
}

type Firewall struct {
	ID         int64
	Nome, Host string
	Porta      int
	GrupoID    int64
	Grupo      string
	ProxyID    int64
	Proxy      string
	Usuario    string
	Senha      string // cifrada
	Ativo      bool
	Chaves     []string
	ChaveNova  string
	Status     string
	Mensagem   string
	Tentado    int64
	OkEm       int64
	Duracao    int64
	Modelo     string
	Versao     string
	Serial     string
	Metodo     string // SSH ou API
	PortaAPI   int
	Token      string // cifrado
}

// Atraso é a idade a partir da qual um backup diário conta como atrasado.
const Atraso = 26 * time.Hour

func (f Firewall) Atrasado() bool {
	return f.Ativo && time.Since(time.Unix(f.OkEm, 0)) > Atraso
}

// Aba separa os firewalls ativos em três grupos que não se repetem.
func (f Firewall) Aba() string {
	switch {
	case !f.Ativo:
		return ""
	case f.Status == Falha:
		return "falhou"
	case f.Atrasado():
		return "fazer"
	}
	return "concluido"
}

type Versao struct {
	ID, FirewallID  int64
	Hash, Mascara   string
	Quando, Tamanho int64
	Mais, Menos     int
	Origem          string
	Metodo          string
}

type Execucao struct {
	Quando, Duracao          int64
	Status, Mensagem, Origem string
}

func lista(s string) (r []string) { json.Unmarshal([]byte(s), &r); return }

func Texto(l []string) string {
	if l == nil {
		l = []string{}
	}
	b, _ := json.Marshal(l)
	return string(b)
}

const selFw = `SELECT f.id,f.nome,f.host,f.porta,f.grupo_id,g.nome,COALESCE(f.proxy_id,0),COALESCE(p.nome,''),f.usuario,f.senha,f.ativo,
 f.chaves,f.chave_nova,f.status,f.mensagem,f.tentado,f.ok_em,f.duracao,f.modelo,f.versao,f.serial,f.metodo,f.porta_api,f.token
 FROM firewalls f JOIN grupos g ON g.id=f.grupo_id LEFT JOIN proxies p ON p.id=f.proxy_id `

func (b *Banco) Firewalls(onde string, args ...any) ([]Firewall, error) {
	q, err := b.Query(selFw+onde+` ORDER BY g.nome COLLATE NOCASE, f.nome COLLATE NOCASE`, args...)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var r []Firewall
	for q.Next() {
		var f Firewall
		var ch string
		if err := q.Scan(&f.ID, &f.Nome, &f.Host, &f.Porta, &f.GrupoID, &f.Grupo, &f.ProxyID, &f.Proxy, &f.Usuario, &f.Senha, &f.Ativo,
			&ch, &f.ChaveNova, &f.Status, &f.Mensagem, &f.Tentado, &f.OkEm, &f.Duracao, &f.Modelo, &f.Versao, &f.Serial,
			&f.Metodo, &f.PortaAPI, &f.Token); err != nil {
			return nil, err
		}
		f.Chaves = lista(ch)
		r = append(r, f)
	}
	return r, q.Err()
}

func (b *Banco) Firewall(id int64) (Firewall, error) {
	l, err := b.Firewalls(`WHERE f.id=?`, id)
	if err == nil && len(l) == 0 {
		err = sql.ErrNoRows
	}
	if err != nil {
		return Firewall{}, err
	}
	return l[0], nil
}

func (b *Banco) Proxies() ([]Proxy, error) {
	q, err := b.Query(`SELECT id,nome,host,porta,usuario,senha,simultaneos,chaves,chave_nova,(SELECT count(*) FROM firewalls WHERE proxy_id=proxies.id) FROM proxies ORDER BY nome COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var r []Proxy
	for q.Next() {
		var p Proxy
		var ch string
		if err := q.Scan(&p.ID, &p.Nome, &p.Host, &p.Porta, &p.Usuario, &p.Senha, &p.Simultaneos, &ch, &p.ChaveNova, &p.Firewalls); err != nil {
			return nil, err
		}
		p.Chaves = lista(ch)
		r = append(r, p)
	}
	return r, q.Err()
}

func (b *Banco) Proxy(id int64) (Proxy, error) {
	l, err := b.Proxies()
	if err != nil {
		return Proxy{}, err
	}
	for _, p := range l {
		if p.ID == id {
			return p, nil
		}
	}
	return Proxy{}, sql.ErrNoRows
}

func (b *Banco) Versoes(fw int64) ([]Versao, error) {
	q, err := b.Query(`SELECT id,firewall_id,hash,mascara,quando,tamanho,mais,menos,origem,metodo FROM versoes WHERE firewall_id=? ORDER BY quando DESC,id DESC`, fw)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var r []Versao
	for q.Next() {
		var v Versao
		if err := q.Scan(&v.ID, &v.FirewallID, &v.Hash, &v.Mascara, &v.Quando, &v.Tamanho, &v.Mais, &v.Menos, &v.Origem, &v.Metodo); err != nil {
			return nil, err
		}
		r = append(r, v)
	}
	return r, q.Err()
}

func (b *Banco) UltimaVersao(fw int64) (*Versao, error) {
	var v Versao
	err := b.QueryRow(`SELECT id,firewall_id,hash,mascara,quando,tamanho,metodo FROM versoes WHERE firewall_id=? ORDER BY quando DESC,id DESC LIMIT 1`, fw).
		Scan(&v.ID, &v.FirewallID, &v.Hash, &v.Mascara, &v.Quando, &v.Tamanho, &v.Metodo)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}

func (b *Banco) Execucoes(fw int64, n int) ([]Execucao, error) {
	q, err := b.Query(`SELECT quando,duracao,status,mensagem,origem FROM execucoes WHERE firewall_id=? ORDER BY quando DESC,id DESC LIMIT ?`, fw, n)
	if err != nil {
		return nil, err
	}
	defer q.Close()
	var r []Execucao
	for q.Next() {
		var e Execucao
		if err := q.Scan(&e.Quando, &e.Duracao, &e.Status, &e.Mensagem, &e.Origem); err != nil {
			return nil, err
		}
		r = append(r, e)
	}
	return r, q.Err()
}

// Config é o conjunto de ajustes editáveis na tela.
type Config struct {
	Usuario, Senha string // credencial padrão; Senha cifrada
	AgendaAtiva    bool
	AgendaHora     string
	Simultaneos    int
	AjustarConsole bool
	UltimaAgenda   string

	APIUsuario string   // nome sugerido para o usuário de API nos FortiGates
	APIOrigens []string // IPs que usam o token

	AlertaModo     string // "" desligado, "problemas" ou "sempre"
	AlertaHora     string
	UltimoAlerta   string // dia do último resumo programado
	AlertaURL      string // só a base, sem /send/text
	AlertaGrupos   []GrupoWA
	AlertaChave    string // cifrada
	AlertaDestinos []string
	AlertaUltimo   string
}

// GrupoWA é um grupo de WhatsApp da instância.
type GrupoWA struct{ ID, Nome string }

func (b *Banco) Config() (Config, error) {
	c := Config{AlertaHora: "08:30", APIUsuario: "verkom-svc-api", AgendaHora: "02:00", Simultaneos: 12, AjustarConsole: true}
	q, err := b.Query(`SELECT chave,valor FROM config`)
	if err != nil {
		return c, err
	}
	defer q.Close()
	for q.Next() {
		var k, v string
		if err := q.Scan(&k, &v); err != nil {
			return c, err
		}
		switch k {
		case "usuario":
			c.Usuario = v
		case "senha":
			c.Senha = v
		case "agenda_ativa":
			c.AgendaAtiva = v == "1"
		case "agenda_hora":
			c.AgendaHora = v
		case "simultaneos":
			fmt.Sscan(v, &c.Simultaneos)
		case "ajustar_console":
			c.AjustarConsole = v == "1"
		case "ultima_agenda":
			c.UltimaAgenda = v
		case "alerta_modo":
			c.AlertaModo = v
		case "api_usuario":
			c.APIUsuario = v
		case "api_origens":
			c.APIOrigens = lista(v)
		case "alerta_hora":
			c.AlertaHora = v
		case "ultimo_alerta":
			c.UltimoAlerta = v
		case "alerta_grupos":
			json.Unmarshal([]byte(v), &c.AlertaGrupos)
		case "alerta_url":
			c.AlertaURL = v
		case "alerta_chave":
			c.AlertaChave = v
		case "alerta_destinos":
			c.AlertaDestinos = lista(v)
		case "alerta_ultimo":
			c.AlertaUltimo = v
		}
	}
	return c, q.Err()
}

func (b *Banco) Definir(chave, valor string) error {
	_, err := b.Exec(`INSERT INTO config VALUES(?,?) ON CONFLICT(chave) DO UPDATE SET valor=excluded.valor`, chave, valor)
	return err
}

func (b *Banco) Auditar(usuario, acao string) {
	b.Exec(`INSERT INTO auditoria(quando,usuario,acao) VALUES(?,?,?)`, time.Now().Unix(), usuario, acao)
}

func Duplicado(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint")
}
