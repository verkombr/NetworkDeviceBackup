// Package simulador imita um FortiGate e um proxy SSH para os testes.
package simulador

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type Fortigate struct {
	Nome, Usuario, Senha string
	Antigo               bool // só algoritmos de FortiOS antigo
	Vdom                 bool
	Aviso                bool // exige "a" para aceitar o aviso de login
	SoLeitura            bool // recusa "config"
	Cortar               bool // derruba a conexão no meio do download
	Truncar              bool // devolve a configuração sem o final
	Atraso               time.Duration
	Regras               int
	FalharVezes          int32 // derruba as primeiras N conexões

	mu      sync.Mutex
	Modo    string // "more" ou "standard"
	Extra   string
	Logins  atomic.Int32
	Simult  atomic.Int32
	MaxSim  atomic.Int32
	Escrita atomic.Int32 // comandos que alteram configuração, fora a paginação
	host    ssh.Signer
	l       net.Listener
}

func chave() ssh.Signer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, _ := ssh.NewSignerFromKey(k)
	return s
}

func (f *Fortigate) Endereco() (string, int) {
	a := f.l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}
func (f *Fortigate) Fechar()      { f.l.Close() }
func (f *Fortigate) TrocarChave() { f.mu.Lock(); f.host = chave(); f.mu.Unlock() }
func (f *Fortigate) Mudar(x string) {
	f.mu.Lock()
	f.Extra = x
	f.mu.Unlock()
}
func (f *Fortigate) ModoAtual() string { f.mu.Lock(); defer f.mu.Unlock(); return f.Modo }

func (f *Fortigate) Iniciar() error {
	if f.Modo == "" {
		f.Modo = "more"
	}
	f.host = chave()
	var err error
	if f.l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		return err
	}
	go func() {
		for {
			c, err := f.l.Accept()
			if err != nil {
				return
			}
			if atomic.AddInt32(&f.FalharVezes, -1) >= 0 {
				c.Close()
				continue
			}
			go f.atender(c)
		}
	}()
	return nil
}

func (f *Fortigate) config() *ssh.ServerConfig {
	c := &ssh.ServerConfig{PasswordCallback: func(m ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		f.Logins.Add(1)
		if m.User() == f.Usuario && string(p) == f.Senha {
			return nil, nil
		}
		return nil, fmt.Errorf("não")
	}}
	if f.Antigo {
		c.KeyExchanges = []string{"diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"}
		c.Ciphers = []string{"aes128-cbc", "3des-cbc"}
		c.MACs = []string{"hmac-sha1"}
	}
	f.mu.Lock()
	c.AddHostKey(f.host)
	f.mu.Unlock()
	return c
}

func (f *Fortigate) atender(n net.Conn) {
	defer n.Close()
	con, canais, ps, err := ssh.NewServerConn(n, f.config())
	if err != nil {
		return
	}
	s := f.Simult.Add(1)
	defer f.Simult.Add(-1)
	for m := f.MaxSim.Load(); s > m && !f.MaxSim.CompareAndSwap(m, s); m = f.MaxSim.Load() {
	}
	go ssh.DiscardRequests(ps)
	for nc := range canais {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, rs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for r := range rs {
				if r.WantReply {
					r.Reply(true, nil)
				}
				if r.Type == "shell" {
					go func() { f.terminal(ch, con); ch.Close(); con.Close() }()
				}
			}
		}()
	}
}

func sal() string {
	b := make([]byte, 48)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// Configuracao muda os trechos ENC a cada leitura, como o FortiOS.
func (f *Fortigate) Configuracao() string {
	f.mu.Lock()
	extra := f.Extra
	f.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "#config-version=FGT60F-7.2.8-FW-build1639-240313:opmode=0:vdom=0:user=%s\n#conf_file_ver=%d\n#buildno=1639\n#global_vdom=1\n", f.Usuario, time.Now().UnixNano())
	if f.Vdom {
		b.WriteString("\nconfig vdom\nedit root\nnext\nend\n\nconfig global\n")
	}
	fmt.Fprintf(&b, "config system global\n    set admin-sport 8443\n    set alias \"%s\"\n    set hostname \"%s\"\nend\n", f.Nome, f.Nome)
	fmt.Fprintf(&b, "config system admin\n    edit \"admin\"\n        set accprofile \"super_admin\"\n        set password ENC %s\n    next\nend\n", sal())
	fmt.Fprintf(&b, "config vpn certificate local\n    edit \"Fortinet_CA\"\n        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\n%s\n-----END ENCRYPTED PRIVATE KEY-----\"\n    next\nend\n", sal())
	b.WriteString("config system replacemsg admin \"pre_admin-disclaimer-text\"\n    set buffer \"Acesso restrito #\n\nLinha # com cerquilha\n\"\nend\n")
	b.WriteString("config firewall policy\n")
	for i := 1; i <= f.Regras; i++ {
		fmt.Fprintf(&b, "    edit %d\n        set name \"regra-%d\"\n        set srcintf \"internal\"\n        set dstintf \"wan1\"\n        set action accept\n        set service \"HTTPS\"\n    next\n", i, i)
	}
	b.WriteString(extra + "end\n")
	return b.String()
}

func (f *Fortigate) terminal(ch ssh.Channel, con *ssh.ServerConn) {
	r := bufio.NewReader(ch)
	if f.Aviso {
		io.WriteString(ch, "Acesso monitorado # uso restrito\r\n(Press 'a' to accept):")
		for {
			b, err := r.ReadByte()
			if err != nil {
				return
			}
			if b == 'a' {
				break
			}
		}
		io.WriteString(ch, "\r\n")
	}
	time.Sleep(f.Atraso)
	ctx := ""
	prompt := func() {
		if ctx != "" {
			io.WriteString(ch, f.Nome+" ("+ctx+") # ")
		} else {
			io.WriteString(ch, f.Nome+" # ")
		}
	}
	saida := func(t string) bool {
		f.mu.Lock()
		more := f.Modo == "more"
		f.mu.Unlock()
		ls := strings.SplitAfter(strings.ReplaceAll(t, "\n", "\r\n"), "\n")
		for i := 0; i < len(ls); i += 23 {
			if f.Cortar && i > 46 {
				con.Close()
				return false
			}
			if _, err := io.WriteString(ch, strings.Join(ls[i:min(i+23, len(ls))], "")); err != nil {
				return false
			}
			if more && i+23 < len(ls) {
				io.WriteString(ch, "--More-- ")
				if _, err := r.ReadByte(); err != nil {
					return false
				}
				io.WriteString(ch, "\r         \r")
			}
		}
		return true
	}
	global := false
	prompt()
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return
		}
		l = strings.TrimSpace(l)
		io.WriteString(ch, l+"\r\n")
		time.Sleep(f.Atraso / 10)
		precisaGlobal := f.Vdom && !global
		switch {
		case l == "":
		case l == "get system status":
			v := "disable"
			if f.Vdom {
				v = "multiple"
			}
			if !saida("Version: FortiGate-60F v7.2.8,build1639,240313 (GA.M)\nVirus-DB: 1.00000(2018-04-09 18:07)\nSerial-Number: FGT60FTK00000001\nHostname: " + f.Nome + "\nVirtual domain configuration: " + v + "\n") {
				return
			}
		case l == "config global" && f.Vdom:
			global, ctx = true, "global"
		case l == "show full-configuration system console":
			if precisaGlobal {
				saida("command parse error before 'console'\nCommand fail. Return code -61\n")
			} else {
				saida("config system console\n    set baudrate 9600\n    set output " + f.ModoAtual() + "\nend\n")
			}
		case l == "config system console":
			if f.SoLeitura || precisaGlobal {
				saida("Unknown action 0\nCommand fail. Return code -1\n")
			} else {
				ctx = "console"
			}
		case strings.HasPrefix(l, "set output ") && ctx == "console":
			f.mu.Lock()
			f.Modo = strings.TrimPrefix(l, "set output ")
			f.mu.Unlock()
		case l == "end":
			if ctx == "console" && global {
				ctx = "global"
			} else if ctx != "" {
				ctx, global = "", false
			} else {
				saida("Unknown action 0\n")
			}
		case l == "show full-configuration":
			t := f.Configuracao()
			if f.Truncar {
				t = t[:strings.LastIndex(t[:len(t)*2/3], "\n")+1]
			}
			if !saida(t) {
				return
			}
		default:
			f.Escrita.Add(1)
			saida("Unknown action 0\n")
		}
		prompt()
	}
}

// Proxy é um servidor SSH que só repassa túneis, como os proxies do Zabbix.
type Proxy struct {
	Usuario, Senha string
	Simult, MaxSim atomic.Int32
	l              net.Listener
}

func (p *Proxy) Endereco() (string, int) {
	a := p.l.Addr().(*net.TCPAddr)
	return a.IP.String(), a.Port
}
func (p *Proxy) Fechar() { p.l.Close() }

func (p *Proxy) Iniciar() error {
	c := &ssh.ServerConfig{KeyboardInteractiveCallback: func(m ssh.ConnMetadata, pergunta ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		r, err := pergunta("", "", []string{"Password: "}, []bool{false})
		if err == nil && m.User() == p.Usuario && len(r) == 1 && r[0] == p.Senha {
			return nil, nil
		}
		return nil, fmt.Errorf("não")
	}}
	c.AddHostKey(chave())
	var err error
	if p.l, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		return err
	}
	go func() {
		for {
			n, err := p.l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer n.Close()
				_, canais, rs, err := ssh.NewServerConn(n, c)
				if err != nil {
					return
				}
				s := p.Simult.Add(1)
				defer p.Simult.Add(-1)
				for m := p.MaxSim.Load(); s > m && !p.MaxSim.CompareAndSwap(m, s); m = p.MaxSim.Load() {
				}
				go ssh.DiscardRequests(rs)
				for nc := range canais {
					var d struct {
						Host  string
						Porta uint32
						OH    string
						OP    uint32
					}
					if nc.ChannelType() != "direct-tcpip" || ssh.Unmarshal(nc.ExtraData(), &d) != nil {
						nc.Reject(ssh.UnknownChannelType, "")
						continue
					}
					alvo, err := net.Dial("tcp", net.JoinHostPort(d.Host, fmt.Sprint(d.Porta)))
					if err != nil {
						nc.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					ch, r2, err := nc.Accept()
					if err != nil {
						alvo.Close()
						continue
					}
					go ssh.DiscardRequests(r2)
					go func() { io.Copy(ch, alvo); ch.Close() }()
					go func() { io.Copy(alvo, ch); alvo.Close() }()
				}
			}()
		}
	}()
	return nil
}
