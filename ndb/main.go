// ndb: backup versionado de firewalls.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata"

	"golang.org/x/term"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/cofre"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/importar"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/motor"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/versoes"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/web"
)

var versao = "dev"

const ajuda = `Uso: ndb <comando>

  servir                         inicia o sistema
  usuario <nome> [admin|leitura] cria um usuário ou troca a senha
  importar-v1 [-db arquivo] [-git pasta]
                                 traz cadastro e histórico do FortiBackup v1
  verificar                      confere a integridade de todos os históricos
  versao

Variáveis: NDB_DADOS, NDB_CHAVE, NDB_PORTA, NDB_TLS (auto|nao), NDB_INFO_TOKEN, NDB_REDES
`

func env(k, padrao string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return padrao
}

func main() {
	if len(os.Args) < 2 {
		fmt.Print(ajuda)
		os.Exit(2)
	}
	if err := executar(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "Erro:", err)
		os.Exit(1)
	}
}

func executar(cmd string, args []string) error {
	if cmd == "versao" {
		fmt.Println(versao)
		return nil
	}
	if cmd != "servir" && cmd != "usuario" && cmd != "importar-v1" && cmd != "verificar" {
		fmt.Print(ajuda)
		return errors.New("comando desconhecido: " + cmd)
	}
	dados := env("NDB_DADOS", "dados")
	if err := os.MkdirAll(dados, 0o700); err != nil {
		return err
	}
	b, err := banco.Abrir(filepath.Join(dados, "ndb.db"))
	if err != nil {
		return err
	}
	defer b.Close()
	if cmd == "usuario" {
		return usuario(b, args)
	}
	d, err := versoes.Novo(filepath.Join(dados, "repos"))
	if err != nil {
		return err
	}
	if cmd == "verificar" {
		return verificar(b, d)
	}
	// Com senhas já gravadas, uma chave nova não serviria: melhor parar e avisar.
	var senhas int
	if err := b.QueryRow(`SELECT (SELECT count(*) FROM proxies)+(SELECT count(*) FROM firewalls WHERE senha<>'')+(SELECT count(*) FROM config WHERE chave IN('senha','alerta_chave') AND valor<>'')`).Scan(&senhas); err != nil {
		return err
	}
	c, err := cofre.Abrir(env("NDB_CHAVE", filepath.Join(dados, "chave")), senhas == 0)
	if err != nil {
		return err
	}
	if cmd == "importar-v1" {
		f := flag.NewFlagSet("importar-v1", flag.ContinueOnError)
		db := f.String("db", "/opt/fortibackup/firewalls.db", "banco da v1")
		git := f.String("git", "/opt/fortibackup/backups", "pasta de backups da v1 (vazio = só o cadastro)")
		if err := f.Parse(args); err != nil {
			return err
		}
		return importar.V1(b, c, d, *db, *git, func(s string, a ...any) { fmt.Printf(s+"\n", a...) })
	}
	return servir(b, c, d, dados)
}

func usuario(b *banco.Banco, args []string) error {
	if len(args) < 1 {
		return errors.New("informe o nome: ndb usuario <nome> [admin|leitura]")
	}
	papel := "admin"
	if len(args) > 1 {
		papel = args[1]
	}
	var senha string
	if fd := int(os.Stdin.Fd()); term.IsTerminal(fd) {
		fmt.Print("Senha (mínimo 10 caracteres, não aparece na tela): ")
		p, err := term.ReadPassword(fd)
		fmt.Print("\nRepita a senha: ")
		if err != nil {
			return err
		}
		q, err := term.ReadPassword(fd)
		fmt.Println()
		if err != nil {
			return err
		}
		if string(p) != string(q) {
			return errors.New("as senhas não são iguais")
		}
		senha = string(p)
	} else {
		l, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		senha = strings.TrimRight(l, "\r\n")
	}
	if err := web.SalvarUsuario(b, args[0], senha, papel); err != nil {
		return err
	}
	fmt.Printf("Usuário %s pronto (%s).\n", args[0], papel)
	return nil
}

func verificar(b *banco.Banco, d *versoes.Deposito) error {
	l, err := b.Firewalls(`WHERE EXISTS(SELECT 1 FROM versoes WHERE firewall_id=f.id)`)
	if err != nil {
		return err
	}
	ruins := 0
	for _, f := range l {
		if err := d.Verificar(f.ID); err != nil {
			ruins++
			fmt.Printf("%s: %v\n", f.Nome, err)
		}
	}
	if ruins > 0 {
		return fmt.Errorf("%d de %d históricos com problema", ruins, len(l))
	}
	fmt.Printf("%d históricos íntegros.\n", len(l))
	return nil
}

func servir(b *banco.Banco, c *cofre.Cofre, d *versoes.Deposito, dados string) error {
	m := motor.Novo(b, c, d)
	seguro := env("NDB_TLS", "auto") != "nao"
	s := &web.Servidor{M: m, Token: os.Getenv("NDB_INFO_TOKEN"), Seguro: seguro, Versao: versao}
	var err error
	if s.Redes, err = web.Redes(os.Getenv("NDB_REDES")); err != nil {
		return err
	}
	h, err := s.Manipulador()
	if err != nil {
		return err
	}
	porta := env("NDB_PORTA", "5050")
	l, err := net.Listen("tcp", ":"+porta)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 5 * time.Minute,
		IdleTimeout: 2 * time.Minute, ErrorLog: log.New(io.Discard, "", 0)}
	esquema := "http"
	if seguro {
		cert, err := certificado(dados)
		if err != nil {
			return err
		}
		l = tls.NewListener(redireciona{l}, &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
		esquema = "https"
	}
	go m.Agenda()
	falhou := make(chan error, 1)
	go func() { falhou <- srv.Serve(l) }()
	slog.Info("ndb no ar", "versao", versao, "endereco", esquema+"://0.0.0.0:"+porta)
	sinal, para := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer para()
	select {
	case err := <-falhou:
		return err
	case <-sinal.Done():
	}
	slog.Info("encerrando; esperando backups em andamento")
	m.Encerrar(60 * time.Second)
	ctx, cancela := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancela()
	srv.Shutdown(ctx)
	return nil
}

// certificado usa tls.crt/tls.key da pasta de dados ou gera um próprio, de 10 anos.
func certificado(dados string) (tls.Certificate, error) {
	fc, fk := filepath.Join(dados, "tls.crt"), filepath.Join(dados, "tls.key")
	if _, err := os.Stat(fc); errors.Is(err, os.ErrNotExist) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
		host, _ := os.Hostname()
		t := &x509.Certificate{SerialNumber: n, Subject: pkix.Name{CommonName: host}, DNSNames: []string{host, "localhost"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		if as, err := net.InterfaceAddrs(); err == nil {
			for _, a := range as {
				if p, ok := a.(*net.IPNet); ok {
					t.IPAddresses = append(t.IPAddresses, p.IP)
				}
			}
		}
		der, err := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
		if err != nil {
			return tls.Certificate{}, err
		}
		kb, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return tls.Certificate{}, err
		}
		if err := os.WriteFile(fk, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			return tls.Certificate{}, err
		}
		if err := os.WriteFile(fc, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
			return tls.Certificate{}, err
		}
	}
	return tls.LoadX509KeyPair(fc, fk)
}

// redireciona manda para https quem digitar http:// na mesma porta.
type redireciona struct{ net.Listener }

func (l redireciona) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &espiada{Conn: c}, nil
}

type espiada struct {
	net.Conn
	visto bool
}

func (e *espiada) Read(b []byte) (int, error) {
	n, err := e.Conn.Read(b)
	if e.visto || n == 0 {
		return n, err
	}
	e.visto = true
	if b[0] == 0x16 { // início de TLS
		return n, err
	}
	// Junta o resto do cabeçalho; o prazo impede que alguém prenda a conexão.
	e.Conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	r := bufio.NewReader(io.LimitReader(io.MultiReader(strings.NewReader(string(b[:n])), e.Conn), 16<<10))
	if q, er := http.ReadRequest(r); er == nil {
		fmt.Fprintf(e.Conn, "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://%s%s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", q.Host, q.URL.EscapedPath())
	}
	return 0, io.EOF
}
