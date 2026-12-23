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
	switch r.Method + r.URL.Path {
	case "GET/group/list":
		w.Write([]byte(`{"message":"success","data":[{"JID":"120363000000000002@g.us","OwnerJID":"x","Name":"Plantão"},{"JID":"120363000000000001@g.us","Name":"NOC"}]}`))
	case "POST/send/text":
		var m map[string]string
		json.NewDecoder(r.Body).Decode(&m)
		e.msgs = append(e.msgs, m)
	default:
		w.WriteHeader(404)
	}
}

func ligar(t *testing.T, m *Motor, modo string, cods ...int) *evolution {
	e := &evolution{cods: cods}
	s := httptest.NewServer(e)
	t.Cleanup(s.Close)
	for k, v := range map[string]string{"alerta_modo": modo, "alerta_url": s.URL, "alerta_chave": m.C.Cifrar("CHAVE"),
		"alerta_destinos": `["5511999990000","120363000000000001@g.us"]`, "agenda_ativa": "1"} {
		if err := m.B.Definir(k, v); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func TestResumoProgramado(t *testing.T) {
	for nome, c := range map[string]struct {
		modo     string
		falha    bool
		cods     []int
		mensagem int
	}{
		"problema avisa":           {"problemas", true, nil, 2},
		"sem problema fica quieto": {"problemas", false, nil, 0},
		"todo dia":                 {"sempre", false, nil, 2},
		"desligado":                {"", true, nil, 0},
		"repete em erro 500":       {"sempre", false, []int{500}, 2},
	} {
		t.Run(nome, func(t *testing.T) {
			m := novo(t)
			e := ligar(t, m, c.modo, c.cods...)
			m.rodar(t, m.por(t, &simulador.Fortigate{Nome: "FW-BOM", Regras: 5}, 0))
			m.rodar(t, m.por(t, &simulador.Fortigate{Nome: "FW-DOIS", Regras: 100, Cortar: c.falha}, 0))
			if c.falha {
				m.por(t, &simulador.Fortigate{Nome: "FW-NUNCA"}, 0)
			}
			hoje := time.Now()
			as := func(h, min int) time.Time {
				return time.Date(hoje.Year(), hoje.Month(), hoje.Day(), h, min, 0, 0, time.Local)
			}
			if m.verificarResumo(as(8, 29)) {
				t.Error("enviou antes da hora")
			}
			if g := m.verificarResumo(as(8, 30)); g != (c.modo != "") {
				t.Errorf("às 8:30: %v", g)
			}
			if m.verificarResumo(as(8, 31)) {
				t.Error("repetiu no mesmo dia")
			}
			m.wg.Wait()
			if len(e.msgs) != c.mensagem {
				t.Fatalf("%d mensagens, esperava %d", len(e.msgs), c.mensagem)
			}
			if c.mensagem == 0 {
				return
			}
			x := e.msgs[0]["text"]
			quer := []string{"Concluídos: 2 de 2", "Falharam: 0", "A fazer: 0"}
			if c.falha {
				quer = []string{"Concluídos: 1 de 3", "Falharam: 1", "A fazer: 1", "• FW-DOIS (Sem grupo): ", "• FW-NUNCA (Sem grupo): nunca teve backup"}
			}
			for _, q := range quer {
				if !strings.Contains(x, q) {
					t.Errorf("falta %q em:\n%s", q, x)
				}
			}
			if strings.Contains(x, "FW-BOM") || e.msgs[1]["number"] != "120363000000000001@g.us" {
				t.Errorf("destino %q, texto:\n%s", e.msgs[1]["number"], x)
			}
		})
	}
}

func TestGruposEErros(t *testing.T) {
	m := novo(t)
	e := ligar(t, m, "sempre")
	if n, err := m.BuscarGrupos(); err != nil || n != 2 {
		t.Fatal(n, err)
	}
	if c, _ := m.B.Config(); c.AlertaGrupos[0].Nome != "NOC" || c.AlertaGrupos[1].ID != "120363000000000002@g.us" {
		t.Errorf("%+v", c.AlertaGrupos)
	}
	e.cods, e.n = []int{400, 400}, 0
	err := m.EnviarWhatsApp("x")
	if err == nil || e.n != 2 || !strings.Contains(err.Error(), "NOC: ") {
		t.Fatalf("erro %v, %d pedidos", err, e.n)
	}
}
