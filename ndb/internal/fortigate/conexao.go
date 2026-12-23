// Package fortigate baixa a configuração de um FortiGate por SSH, direto ou
// atravessando um proxy (jump host), sem esperas fixas.
package fortigate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Destino é um equipamento SSH (firewall ou proxy).
type Destino struct {
	Nome    string
	Host    string
	Porta   int
	Usuario string
	Senha   string
	// Chaves são as impressões digitais SSH já aceitas. Vazio = aceitar e registrar a primeira.
	Chaves []string
}

func (d Destino) endereco() string { return net.JoinHostPort(d.Host, strconv.Itoa(d.Porta)) }

// ErroLogin não deve ser repetido: insistir bloqueia o usuário no equipamento.
type ErroLogin struct{ Onde, Motivo string }

func (e *ErroLogin) Error() string {
	if e.Motivo != "" {
		return e.Motivo
	}
	return "Usuário ou senha recusados em " + e.Onde
}

// ErroChave indica que a identidade SSH mudou desde o último backup.
type ErroChave struct {
	Proxy  bool
	TLS    bool // certificado da API, e não chave SSH
	Onde   string
	Digest string
}

func (e *ErroChave) Error() string {
	if e.TLS {
		return "O certificado HTTPS de " + e.Onde + " mudou; confirme se ele foi renovado ou se o equipamento foi trocado antes de aceitar"
	}
	return "A chave SSH de " + e.Onde + " mudou; confirme se o equipamento foi trocado antes de aceitar"
}

// Os FortiGates antigos só falam os algoritmos do fim da lista. A troca de chaves
// começa pelos mesmos métodos que a v1 (Netmiko) já usa com sucesso na base.
var (
	kexFortigate = []string{
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group14-sha1",
		"diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1",
	}
	chavesHost = []string{
		"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa", "ssh-dss",
	}
)

func unir(a, b []string) []string {
	r := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(r, x) {
			r = append(r, x)
		}
	}
	return r
}

func configurar(d Destino, proxy bool, vista *string) *ssh.ClientConfig {
	ok, velho := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	kex := unir(ok.KeyExchanges, velho.KeyExchanges)
	if !proxy {
		kex = unir(kexFortigate, kex)
	}
	return &ssh.ClientConfig{
		User: d.Usuario,
		Config: ssh.Config{
			KeyExchanges: kex,
			Ciphers:      unir(ok.Ciphers, velho.Ciphers),
			MACs:         unir(ok.MACs, velho.MACs),
		},
		HostKeyAlgorithms: chavesHost,
		Auth: []ssh.AuthMethod{
			ssh.Password(d.Senha),
			ssh.KeyboardInteractive(func(_, _ string, perguntas []string, _ []bool) ([]string, error) {
				r := make([]string, len(perguntas))
				for i := range r {
					r[i] = d.Senha
				}
				return r, nil
			}),
		},
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			*vista = ssh.FingerprintSHA256(k)
			if len(d.Chaves) == 0 || slices.Contains(d.Chaves, *vista) {
				return nil
			}
			return &ErroChave{Proxy: proxy, Onde: d.Nome, Digest: *vista}
		},
	}
}

func abrir(ctx context.Context, con net.Conn, d Destino, proxy bool, limite time.Duration) (*ssh.Client, string, error) {
	var vista string
	// A conexão que atravessa o proxy não aceita prazo próprio; fechar serve para os dois casos.
	expirou := make(chan struct{})
	t := time.AfterFunc(limite, func() { close(expirou); con.Close() })
	parar := context.AfterFunc(ctx, func() { con.Close() })
	c, canais, pedidos, err := ssh.NewClientConn(con, d.endereco(), configurar(d, proxy, &vista))
	noPrazo := t.Stop()
	parar()
	if err != nil {
		con.Close()
		var ec *ErroChave
		switch {
		case errors.As(err, &ec):
			return nil, vista, ec
		case ctx.Err() != nil:
			return nil, vista, ctx.Err()
		case !noPrazo:
			<-expirou
			return nil, vista, fmt.Errorf("%s não concluiu o login em %s", d.Nome, limite)
		case strings.Contains(err.Error(), "unable to authenticate"):
			return nil, vista, &ErroLogin{Onde: d.Nome}
		}
		return nil, vista, fmt.Errorf("login em %s: %w", d.Nome, err)
	}
	return ssh.NewClient(c, canais, pedidos), vista, nil
}

// Limites de tempo da coleta.
type Limites struct {
	Conectar time.Duration // abrir a conexão TCP
	Login    time.Duration // negociação e senha
	Silencio time.Duration // sem receber nada durante um comando
	Total    time.Duration // coleta inteira
}

func LimitesPadrao() Limites {
	return Limites{Conectar: 30 * time.Second, Login: 120 * time.Second, Silencio: 120 * time.Second, Total: 20 * time.Minute}
}

// motivo traduz as falhas de rede mais comuns para uma frase curta.
func motivo(err error) string {
	t := strings.ToLower(err.Error())
	var rede net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &rede) && rede.Timeout(), strings.Contains(t, "timed out"):
		return "sem resposta"
	case strings.Contains(t, "refused"):
		return "conexão recusada"
	case strings.Contains(t, "no route to host"), strings.Contains(t, "network is unreachable"):
		return "sem rota"
	case strings.Contains(t, "no such host"), strings.Contains(t, "name or service not known"):
		return "nome não encontrado"
	case strings.Contains(t, "administratively prohibited"):
		return "o proxy não permite túneis SSH"
	}
	return err.Error()
}

// discador abre conexões TCP até o firewall, direto ou por dentro do proxy.
type discador func(ctx context.Context, endereco string) (net.Conn, error)

// rota prepara o caminho até o firewall e devolve a função que o fecha.
func rota(ctx context.Context, px *Destino, l Limites, r *Resultado) (discador, func(), error) {
	disc := net.Dialer{Timeout: l.Conectar}
	if px == nil {
		return func(ctx context.Context, e string) (net.Conn, error) {
			c, err := disc.DialContext(ctx, "tcp", e)
			if err != nil {
				return nil, fmt.Errorf("%s em %s", motivo(err), e)
			}
			return c, nil
		}, func() {}, nil
	}
	con, err := disc.DialContext(ctx, "tcp", px.endereco())
	if err != nil {
		return nil, nil, fmt.Errorf("proxy %s: %s em %s", px.Nome, motivo(err), px.endereco())
	}
	pc, vista, err := abrir(ctx, con, *px, true, l.Login)
	if err != nil {
		return nil, nil, err
	}
	r.ChaveProxy = vista
	fim := make(chan struct{})
	go func() { // mantém o túnel vivo durante coletas longas
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				pc.SendRequest("keepalive@openssh.com", true, nil)
			case <-fim:
				return
			}
		}
	}()
	return func(ctx context.Context, e string) (net.Conn, error) {
		cd, cancela := context.WithTimeout(ctx, l.Conectar)
		defer cancela()
		c, err := pc.DialContext(cd, "tcp", e)
		if err != nil {
			return nil, fmt.Errorf("proxy %s não alcançou %s: %s", px.Nome, e, motivo(err))
		}
		return c, nil
	}, func() { close(fim); pc.Close() }, nil
}

// conectar devolve o cliente SSH do firewall e uma função que fecha tudo o que foi aberto.
func conectar(ctx context.Context, fw Destino, px *Destino, l Limites, r *Resultado) (*ssh.Client, func(), error) {
	discar, fechar, err := rota(ctx, px, l, r)
	if err != nil {
		return nil, nil, err
	}
	con, err := discar(ctx, fw.endereco())
	if err != nil {
		fechar()
		return nil, nil, err
	}
	c, vista, err := abrir(ctx, con, fw, false, l.Login)
	if err != nil {
		fechar()
		return nil, nil, err
	}
	r.ChaveFirewall = vista
	return c, func() { c.Close(); fechar() }, nil
}
