package motor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
)

var clienteAlerta = &http.Client{
	Timeout: 45 * time.Second,
	// A chave vai num cabeçalho; não pode seguir para outro endereço.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (m *Motor) evolution() (c banco.Config, chave string, err error) {
	if c, err = m.B.Config(); err != nil {
		return
	}
	if chave, err = m.C.Decifrar(c.AlertaChave); err == nil && (c.AlertaURL == "" || chave == "") {
		err = errors.New("preencha o endereço e a chave da Evolution")
	}
	return
}

// EnviarWhatsApp manda o texto a todos os destinos pela Evolution Go.
func (m *Motor) EnviarWhatsApp(texto string) error {
	c, chave, err := m.evolution()
	if err != nil {
		return err
	}
	if len(c.AlertaDestinos) == 0 {
		return errors.New("escolha pelo menos um grupo ou número")
	}
	var erros []string
	for _, d := range c.AlertaDestinos {
		if err := m.enviarUm(c.AlertaURL+"/send/text", chave, d, texto); err != nil {
			nome := d
			if i := slices.IndexFunc(c.AlertaGrupos, func(g banco.GrupoWA) bool { return g.ID == d }); i >= 0 {
				nome = c.AlertaGrupos[i].Nome
			}
			erros = append(erros, nome+": "+err.Error())
		}
	}
	if len(erros) > 0 {
		return errors.New(strings.Join(erros, "; "))
	}
	return nil
}

func (m *Motor) enviarUm(url, chave, numero, texto string) error {
	corpo, _ := json.Marshal(map[string]string{"number": numero, "text": texto})
	for i := 0; ; i++ {
		_, tentar, err := chamar(m.ctx, http.MethodPost, url, chave, corpo)
		if err == nil || !tentar || i >= len(m.Pausas) {
			return err
		}
		select {
		case <-time.After(m.Pausas[i]):
		case <-m.ctx.Done():
			return m.ctx.Err()
		}
	}
}

func chamar(ctx context.Context, metodo, url, chave string, corpo []byte) (resp []byte, tentar bool, err error) {
	r, err := http.NewRequestWithContext(ctx, metodo, url, bytes.NewReader(corpo))
	if err != nil {
		return nil, false, err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("apikey", chave)
	res, err := clienteAlerta.Do(r)
	if err != nil {
		// Sem resposta não dá para saber se a mensagem saiu; só repete se nem conectou.
		return nil, strings.Contains(err.Error(), "dial "), err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if res.StatusCode/100 == 2 {
		return b, false, err
	}
	return nil, res.StatusCode >= 500, fmt.Errorf("a Evolution respondeu %d %s", res.StatusCode, encurtar(string(b), 200))
}

// BuscarGrupos lê os grupos de que o número da instância participa e guarda a lista.
func (m *Motor) BuscarGrupos() (int, error) {
	c, chave, err := m.evolution()
	if err != nil {
		return 0, err
	}
	b, _, err := chamar(m.ctx, http.MethodGet, c.AlertaURL+"/group/list", chave, nil)
	if err != nil {
		return 0, err
	}
	var r struct {
		Data []struct {
			JID  string
			Name string
		} `json:"data"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return 0, errors.New("a resposta não parece ser da Evolution Go; confira o endereço")
	}
	var l []banco.GrupoWA
	for _, g := range r.Data {
		if strings.HasSuffix(g.JID, "@g.us") {
			if g.Name == "" {
				g.Name = g.JID
			}
			l = append(l, banco.GrupoWA{ID: g.JID, Nome: g.Name})
		}
	}
	slices.SortFunc(l, func(a, b banco.GrupoWA) int { return strings.Compare(strings.ToLower(a.Nome), strings.ToLower(b.Nome)) })
	j, _ := json.Marshal(l)
	return len(l), m.B.Definir("alerta_grupos", string(j))
}

// verificarResumo manda o resumo do dia na hora marcada.
func (m *Motor) verificarResumo(agora time.Time) bool {
	c, err := m.B.Config()
	if err != nil {
		slog.Error("resumo", "erro", err)
		return false
	}
	dia := agora.Format("2006-01-02")
	if c.AlertaModo == "" || c.UltimoAlerta == dia || agora.Format("15:04") < c.AlertaHora {
		return false
	}
	// Marca antes de enviar: melhor faltar um resumo do que repetir sem parar.
	if err := m.B.Definir("ultimo_alerta", dia); err != nil {
		slog.Error("resumo", "erro", err)
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fechado {
		return false
	}
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		if err := m.EnviarResumo(agora, c.AlertaModo == "problemas"); err != nil {
			slog.Error("resumo por WhatsApp", "erro", err)
		}
	}()
	return true
}

// EnviarResumo monta e envia o resumo geral, e registra o resultado.
func (m *Motor) EnviarResumo(agora time.Time, soProblemas bool) error {
	texto, problemas, err := m.Resumo(agora)
	if err != nil {
		return err
	}
	hora := agora.Format("02/01/2006 15:04")
	res := "Último resumo: enviado em " + hora
	if soProblemas && !problemas {
		res = "Último resumo: sem problemas em " + hora + ", nada enviado"
	} else if err = m.EnviarWhatsApp(texto); err != nil {
		res = "Último resumo: falhou em " + hora + ". " + err.Error()
	}
	m.B.Definir("alerta_ultimo", res)
	return err
}

const maxNoAlerta = 15

// Resumo descreve a situação atual de todos os firewalls ativos.
func (m *Motor) Resumo(agora time.Time) (texto string, problemas bool, err error) {
	l, err := m.B.Firewalls("WHERE f.ativo=1")
	if err != nil {
		return "", false, err
	}
	c, err := m.B.Config()
	if err != nil {
		return "", false, err
	}
	var mudou int
	if err := m.B.QueryRow(`SELECT count(DISTINCT v.firewall_id) FROM versoes v JOIN firewalls f ON f.id=v.firewall_id AND f.ativo=1
		WHERE v.quando>? AND EXISTS(SELECT 1 FROM versoes a WHERE a.firewall_id=v.firewall_id AND a.id<v.id AND a.metodo=v.metodo)`,
		agora.Add(-24*time.Hour).Unix()).Scan(&mudou); err != nil {
		return "", false, err
	}
	var concluidos int
	var falhas, fazer, conferir []string
	for _, f := range l {
		linha := "• " + f.Nome + " (" + f.Grupo + ")"
		switch f.Aba() {
		case "falhou":
			falhas = append(falhas, linha+": "+encurtar(f.Mensagem, 140))
		case "fazer":
			quando := "nunca teve backup"
			if f.OkEm > 0 {
				quando = "último em " + time.Unix(f.OkEm, 0).Format("02/01 15:04")
			}
			fazer = append(fazer, linha+": "+quando)
		default:
			concluidos++
			if f.Status == banco.Alerta {
				conferir = append(conferir, linha+": "+encurtar(f.Mensagem, 140))
			}
		}
	}
	icone := "✅"
	if problemas = len(falhas)+len(fazer)+len(conferir) > 0; problemas {
		icone = "⚠️"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s *Resumo dos backups*\n%s\n\nConcluídos: %d de %d\nFalharam: %d\nA fazer: %d\nMudaram em 24 h: %d",
		icone, agora.Format("02/01/2006 15:04"), concluidos, len(l), len(falhas), len(fazer), mudou)
	if n := len(m.Estados()); n > 0 {
		fmt.Fprintf(&b, "\nEm andamento agora: %d", n)
	}
	if !c.AgendaAtiva {
		b.WriteString("\n\nA rotina diária está desligada.")
	}
	bloco := func(t string, l []string) {
		if len(l) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n\n*%s*\n%s", t, strings.Join(l[:min(len(l), maxNoAlerta)], "\n"))
		if n := len(l) - maxNoAlerta; n > 0 {
			fmt.Fprintf(&b, "\ne mais %d no painel", n)
		}
	}
	bloco("Falharam", falhas)
	bloco("A fazer", fazer)
	bloco("Conferir", conferir)
	return b.String(), problemas, nil
}

func encurtar(s string, n int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > n {
		return string(r[:n]) + "..."
	}
	return string(r)
}
