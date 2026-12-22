package fortigate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Resultado de uma coleta completa e validada.
type Resultado struct {
	Config        string
	Modelo        string
	Versao        string
	Serial        string
	ChaveFirewall string
	ChaveProxy    string
}

var (
	rePrompt    = regexp.MustCompile(`(?:^|[\r\n])([^\r\n]{1,120}?) ?[#$] ?$`)
	reAceite    = regexp.MustCompile(`(?i)to accept\)?:? *$`)
	rePagina    = regexp.MustCompile(`--More-- *$`)
	reContexto  = regexp.MustCompile(` \([^()]*\)$`)
	reApaga     = regexp.MustCompile(`\r +\r`)
	reVersao    = regexp.MustCompile(`(?m)^Version: *(\S+) +v?([0-9][^,\s]*)(?:,(build\d+))?`)
	reSerial    = regexp.MustCompile(`(?m)^Serial-Number: *(\S+)`)
	reVdom      = regexp.MustCompile(`(?m)^Virtual domain configuration: *(multiple|enable|split-task)`)
	reSaida     = regexp.MustCompile(`(?m)^\s*(?:set output|output +:) *(\S+)`)
	reErro      = regexp.MustCompile(`(?m)^(?:Command fail|Unknown action|command parse error)`)
	errSilencio = errors.New("o firewall parou de responder")
)

type sessao struct {
	ctx      context.Context
	entrada  io.Writer
	dados    chan []byte
	fimErro  error
	buf      []byte
	silencio time.Duration
	fim      *regexp.Regexp // prompt deste equipamento
}

func (s *sessao) enviar(t string) error {
	_, err := io.WriteString(s.entrada, t)
	return err
}

// ler acumula a saída até pronto() ser verdadeiro. Só o fim do buffer é examinado,
// então o custo não cresce com o tamanho da configuração.
func (s *sessao) ler(silencio time.Duration, pronto func(cauda []byte) bool) error {
	t := time.NewTimer(silencio)
	defer t.Stop()
	for {
		cauda := s.buf[max(0, len(s.buf)-512):]
		if m := rePagina.FindIndex(cauda); m != nil {
			s.buf = s.buf[:len(s.buf)-len(cauda)+m[0]]
			if err := s.enviar(" "); err != nil {
				return err
			}
		} else if pronto(cauda) {
			return nil
		}
		select {
		case b, ok := <-s.dados:
			if !ok {
				if s.ctx.Err() != nil {
					return s.ctx.Err()
				}
				return fmt.Errorf("o firewall encerrou a conexão: %v", s.fimErro)
			}
			s.buf = append(s.buf, b...)
			t.Reset(silencio)
		case <-t.C:
			return errSilencio
		case <-s.ctx.Done():
			return s.ctx.Err()
		}
	}
}

// acalmar lê o que ainda estiver chegando por um instante curto.
func (s *sessao) acalmar() error {
	err := s.ler(250*time.Millisecond, func([]byte) bool { return false })
	if errors.Is(err, errSilencio) {
		return nil
	}
	return err
}

// iniciar passa pelo aviso de login, se houver, e descobre o prompt.
func (s *sessao) iniciar() error {
	aceitou := false
	for i := 0; i < 5; i++ {
		var aviso bool
		err := s.ler(s.silencio, func(c []byte) bool {
			aviso = !aceitou && reAceite.Match(c)
			return aviso || rePrompt.Match(c)
		})
		if err != nil {
			return fmt.Errorf("aguardando o prompt: %w", err)
		}
		if aviso {
			aceitou = true
			s.buf = nil
			if err := s.enviar("a\n"); err != nil {
				return err
			}
			continue
		}
		if err := s.acalmar(); err != nil {
			return err
		}
		if !aceitou && reAceite.Match(s.buf) {
			continue
		}
		// Um ENTER confirma que é mesmo o prompt e não uma linha do aviso de login.
		s.buf = nil
		if err := s.enviar("\n"); err != nil {
			return err
		}
		if err := s.ler(s.silencio, rePrompt.Match); err != nil {
			return fmt.Errorf("confirmando o prompt: %w", err)
		}
		if err := s.acalmar(); err != nil {
			return err
		}
		if m := rePrompt.FindSubmatch(s.buf); m != nil {
			nome := reContexto.ReplaceAllString(strings.TrimSpace(string(m[1])), "")
			s.fim = regexp.MustCompile(`(?:^|[\r\n])` + regexp.QuoteMeta(nome) + `(?: \([^()\r\n]*\))? ?[#$] ?$`)
			return nil
		}
	}
	return errors.New("não foi possível identificar o prompt do firewall")
}

// comando executa e devolve a saída limpa, sem o eco e sem o prompt.
func (s *sessao) comando(c string) (string, error) {
	s.buf = make([]byte, 0, 4096)
	if err := s.enviar(c + "\n"); err != nil {
		return "", err
	}
	if err := s.ler(s.silencio, s.fim.Match); err != nil {
		return "", fmt.Errorf("comando %q: %w", c, err)
	}
	b := s.buf
	corte := max(0, len(b)-512)
	if m := s.fim.FindIndex(b[corte:]); m != nil {
		b = b[:corte+m[0]]
	}
	if bytes.Contains(b, []byte("\r ")) {
		b = reApaga.ReplaceAll(b, nil)
	}
	t := strings.ReplaceAll(string(b), "\r", "")
	if i := strings.IndexByte(t, '\n'); i >= 0 && strings.Contains(t[:i], c) {
		t = t[i+1:]
	} else if strings.TrimSpace(t) == c {
		t = ""
	}
	return t, nil
}

func (s *sessao) varios(cs ...string) (string, error) {
	var r strings.Builder
	for _, c := range cs {
		t, err := s.comando(c)
		r.WriteString(t + "\n")
		if err != nil {
			return r.String(), err
		}
	}
	return r.String(), nil
}

// saidaContinua troca o console para "standard" quando ele está em "more", como a v1
// fazia, e devolve a função que restaura. Sem permissão, o download segue paginado.
func (s *sessao) saidaContinua(vdom bool) (func(), error) {
	noGlobal := func(cs ...string) (string, error) {
		if vdom {
			cs = append(append([]string{"config global"}, cs...), "end")
		}
		return s.varios(cs...)
	}
	t, err := noGlobal("show full-configuration system console")
	if err != nil {
		return nil, err
	}
	m := reSaida.FindStringSubmatch(t)
	if m == nil {
		if t, err = noGlobal("get system console"); err != nil {
			return nil, err
		}
		m = reSaida.FindStringSubmatch(t)
	}
	if m == nil || m[1] != "more" {
		return func() {}, nil
	}
	mudar := func(modo string) error {
		// Sem acesso ao "config", os comandos seguintes sairiam do contexto certo.
		if vdom {
			if _, err := s.comando("config global"); err != nil {
				return err
			}
		}
		t, err := s.comando("config system console")
		if err == nil && !reErro.MatchString(t) {
			_, err = s.varios("set output "+modo, "end")
		}
		if err == nil && vdom {
			_, err = s.comando("end")
		}
		return err
	}
	if err := mudar("standard"); err != nil {
		return nil, err
	}
	return func() {
		s.silencio = 15 * time.Second
		mudar("more")
	}, nil
}

// Coletar conecta, baixa "show full-configuration" e valida o resultado.
func Coletar(ctx context.Context, fw Destino, px *Destino, l Limites, ajustarConsole bool) (r Resultado, err error) {
	ctx, cancela := context.WithTimeout(ctx, l.Total)
	defer cancela()
	defer func() {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("a coleta passou do limite de %s", l.Total)
		}
	}()
	cli, fechar, err := conectar(ctx, fw, px, l, &r)
	if err != nil {
		return r, err
	}
	defer fechar()
	defer context.AfterFunc(ctx, func() { cli.Close() })()

	ses, err := cli.NewSession()
	if err != nil {
		return r, fmt.Errorf("abrindo sessão: %w", err)
	}
	defer ses.Close()
	entrada, err := ses.StdinPipe()
	if err != nil {
		return r, err
	}
	saida, err := ses.StdoutPipe()
	if err != nil {
		return r, err
	}
	// Terminal largo para o eco dos comandos não quebrar linha (mesmo tamanho da v1).
	if err := ses.RequestPty("vt100", 1000, 511, ssh.TerminalModes{}); err != nil {
		return r, fmt.Errorf("terminal: %w", err)
	}
	if err := ses.Shell(); err != nil {
		return r, fmt.Errorf("terminal: %w", err)
	}
	s := &sessao{ctx: ctx, entrada: entrada, dados: make(chan []byte, 64), silencio: l.Silencio}
	fimLeitura := make(chan struct{})
	defer close(fimLeitura)
	go func() {
		defer close(s.dados)
		for {
			b := make([]byte, 32*1024)
			n, err := saida.Read(b)
			if n > 0 {
				select {
				case s.dados <- b[:n]:
				case <-fimLeitura:
					return
				}
			}
			if err != nil {
				s.fimErro = err
				return
			}
		}
	}()

	if err := s.iniciar(); err != nil {
		return r, err
	}
	st, err := s.comando("get system status")
	if err != nil {
		return r, err
	}
	if m := reVersao.FindStringSubmatch(st); m != nil {
		r.Modelo, r.Versao = m[1], strings.TrimSpace(m[2]+" "+m[3])
	}
	if m := reSerial.FindStringSubmatch(st); m != nil {
		r.Serial = m[1]
	}
	if ajustarConsole {
		restaurar, err := s.saidaContinua(reVdom.MatchString(st))
		if err != nil {
			return r, err
		}
		defer restaurar()
	}
	t, err := s.comando("show full-configuration")
	if err != nil {
		return r, err
	}
	if i := strings.Index(t, "#config-version="); i > 0 {
		t = t[i:]
	}
	r.Config = strings.TrimRight(t, " \n") + "\n"
	return r, Validar(r.Config)
}
