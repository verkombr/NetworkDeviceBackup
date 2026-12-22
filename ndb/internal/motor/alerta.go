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
	"strings"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
)

var clienteAlerta = &http.Client{
	Timeout: 20 * time.Second,
	// A chave vai num cabeçalho; não pode seguir para outro endereço.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// EnviarWhatsApp manda o texto a todos os destinos pela Evolution.
func (m *Motor) EnviarWhatsApp(texto string) error {
	c, err := m.B.Config()
	if err != nil {
		return err
	}
	chave, err := m.C.Decifrar(c.AlertaChave)
	if err != nil {
		return err
	}
	if c.AlertaURL == "" || chave == "" || len(c.AlertaDestinos) == 0 {
		return errors.New("preencha o endereço, a chave e os números")
	}
	var erros []string
	for _, d := range c.AlertaDestinos {
		if err := m.enviarUm(c.AlertaURL, chave, d, texto); err != nil {
			erros = append(erros, d+": "+err.Error())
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
		tentar, err := postar(m.ctx, url, chave, corpo)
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

func postar(ctx context.Context, url, chave string, corpo []byte) (tentar bool, err error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(corpo))
	if err != nil {
		return false, err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("apikey", chave)
	res, err := clienteAlerta.Do(r)
	if err != nil {
		// Sem resposta não dá para saber se a mensagem saiu; só repete se nem conectou.
		return strings.Contains(err.Error(), "dial "), err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 300))
	if res.StatusCode/100 == 2 {
		return false, nil
	}
	return res.StatusCode >= 500, fmt.Errorf("a Evolution respondeu %d %s", res.StatusCode, strings.Join(strings.Fields(string(b)), " "))
}

// resumirRotina espera os backups da rotina terminarem e manda o resumo.
func (m *Motor) resumirRotina(ids []int64, inicio time.Time) {
	defer m.wg.Done()
	m.mu.Lock()
	for !m.fechado && m.algum(ids) {
		m.muda.Wait()
	}
	fechado := m.fechado
	m.mu.Unlock()
	if fechado {
		return
	}
	c, err := m.B.Config()
	if err != nil || c.AlertaModo == "" {
		return
	}
	texto, problemas, err := m.Resumo(ids, inicio, time.Now())
	if err != nil {
		slog.Error("resumo da rotina", "erro", err)
		return
	}
	if !problemas && c.AlertaModo != "sempre" {
		return
	}
	res := "Enviado em " + time.Now().Format("02/01/2006 15:04")
	if err := m.EnviarWhatsApp(texto); err != nil {
		slog.Error("alerta por WhatsApp", "erro", err)
		res = "Falhou em " + time.Now().Format("02/01/2006 15:04") + ": " + err.Error()
	}
	m.B.Definir("alerta_ultimo", res)
}

func (m *Motor) algum(ids []int64) bool {
	for _, id := range ids {
		if m.estado[id] != "" {
			return true
		}
	}
	return false
}

const maxNoAlerta = 15

// Resumo monta a mensagem com o resultado dos firewalls indicados.
func (m *Motor) Resumo(ids []int64, inicio, fim time.Time) (texto string, problemas bool, err error) {
	na := make(map[int64]bool, len(ids))
	for _, id := range ids {
		na[id] = true
	}
	l, err := m.B.Firewalls("")
	if err != nil {
		return "", false, err
	}
	var ok, mudou int
	var falhas, alertas []string
	for _, f := range l {
		if !na[f.ID] {
			continue
		}
		linha := "• " + f.Nome + " (" + f.Grupo + "): " + encurtar(f.Mensagem, 140)
		switch f.Status {
		case banco.OK:
			ok++
			if strings.HasPrefix(f.Mensagem, "Nova versão") {
				mudou++
			}
		case banco.Alerta:
			alertas = append(alertas, linha)
		default:
			falhas = append(falhas, linha)
		}
	}
	icone := "✅"
	if problemas = len(falhas)+len(alertas) > 0; problemas {
		icone = "⚠️"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s *Backup dos firewalls*\n%s, em %s\n\n%d de %d concluídos", icone, inicio.Format("02/01 15:04"),
		duracao(fim.Sub(inicio)), ok+len(alertas), ok+len(alertas)+len(falhas))
	fmt.Fprintf(&b, "\n%d com configuração alterada", mudou)
	bloco := func(t string, l []string) {
		if len(l) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n\n*%s (%d)*\n%s", t, len(l), strings.Join(l[:min(len(l), maxNoAlerta)], "\n"))
		if n := len(l) - maxNoAlerta; n > 0 {
			fmt.Fprintf(&b, "\ne mais %d no painel", n)
		}
	}
	bloco("Falharam", falhas)
	bloco("Conferir", alertas)
	return b.String(), problemas, nil
}

func encurtar(s string, n int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) > n {
		return string(r[:n]) + "..."
	}
	return string(r)
}

func duracao(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d s", int(d.Seconds()))
	}
	if d < time.Hour {
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	return fmt.Sprintf("%d h %d min", int(d.Hours()), int(d.Minutes())%60)
}
