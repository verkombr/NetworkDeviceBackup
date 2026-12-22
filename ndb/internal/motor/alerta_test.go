package motor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/simulador"
)

type evolution struct {
	mu   sync.Mutex
	cods []int // respostas em ordem; depois, 200
	msgs []map[string]string
	n    int
}

func (e *evolution) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.n++
	if r.Header.Get("apikey") != "CHAVE" {
		w.WriteHeader(401)
		return
	}
	if len(e.cods) > 0 {
		c := e.cods[0]
		e.cods = e.cods[1:]
		w.WriteHeader(c)
		return
	}
	var m map[string]string
	json.NewDecoder(r.Body).Decode(&m)
	e.msgs = append(e.msgs, m)
}

func ligar(t *testing.T, m *Motor, modo string, cods ...int) *evolution {
	e := &evolution{cods: cods}
	s := httptest.NewServer(e)
	t.Cleanup(s.Close)
	for k, v := range map[string]string{"alerta_modo": modo, "alerta_url": s.URL, "alerta_chave": m.C.Cifrar("CHAVE"),
		"alerta_destinos": `["5511999990000","5511999990001"]`, "agenda_ativa": "1", "agenda_hora": "00:00"} {
		if err := m.B.Definir(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestAlertaDaRotina(t *testing.T) {
	for nome, c := range map[string]struct {
		modo     string
		falha    bool
		cods     []int
		mensagem int
	}{
		"problema avisa":           {"problemas", true, nil, 2},
		"sem problema fica quieto": {"problemas", false, nil, 0},
		"resumo sempre":            {"sempre", false, nil, 2},
		"desligado":                {"", true, nil, 0},
		"repete em erro 500":       {"sempre", false, []int{500}, 2},
	} {
		t.Run(nome, func(t *testing.T) {
			m := novo(t)
			e := ligar(t, m, c.modo, c.cods...)
			m.por(t, &simulador.Fortigate{Nome: "FW-BOM", Regras: 5}, 0)
			m.por(t, &simulador.Fortigate{Nome: "FW-DOIS", Regras: 100, Cortar: c.falha}, 0)
			if !m.verificarAgenda(time.Now()) {
				t.Fatal("a rotina não começou")
			}
			m.wg.Wait()
			if len(e.msgs) != c.mensagem {
				t.Fatalf("%d mensagens, esperava %d", len(e.msgs), c.mensagem)
			}
			if c.mensagem == 0 {
				return
			}
			x := e.msgs[0]["text"]
			if c.falha != strings.Contains(x, "• FW-DOIS (Sem grupo): ") || strings.Contains(x, "FW-BOM") {
				t.Errorf("texto:\n%s", x)
			}
			if e.msgs[0]["number"] == e.msgs[1]["number"] {
				t.Error("mandou duas vezes ao mesmo número")
			}
			if k, _ := m.B.Config(); !strings.HasPrefix(k.AlertaUltimo, "Enviado") {
				t.Errorf("registro: %q", k.AlertaUltimo)
			}
		})
	}
}

func TestAlertaNaoInsisteEmErro400(t *testing.T) {
	m := novo(t)
	e := ligar(t, m, "sempre", 400, 400)
	if err := m.EnviarWhatsApp("x"); err == nil || e.n != 2 {
		t.Fatalf("erro %v, %d pedidos", err, e.n)
	}
}
