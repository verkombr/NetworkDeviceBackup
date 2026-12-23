package simulador

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
)

// API imita a API REST de um FortiGate, com o mesmo conteúdo do simulador SSH.
type API struct {
	F       *Fortigate
	Token   string
	Versao  string // ex.: v7.2.8
	SoPost  bool
	Negar   int // código devolvido no backup, se diferente de zero
	Pedidos atomic.Int32
	Tokens  atomic.Int32 // vezes em que um token chegou
	s       *httptest.Server
}

func (a *API) Fechar() { a.s.Close() }

// Iniciar devolve host e porta.
func (a *API) Iniciar() (string, string) {
	a.s = httptest.NewUnstartedServer(http.HandlerFunc(a.atender))
	a.s.Config.ErrorLog = log.New(io.Discard, "", 0)
	a.s.StartTLS()
	h, p, _ := strings.Cut(strings.TrimPrefix(a.s.URL, "https://"), ":")
	return h, p
}

func (a *API) atender(w http.ResponseWriter, r *http.Request) {
	a.Pedidos.Add(1)
	if r.Header.Get("Authorization") != "" {
		a.Tokens.Add(1)
	}
	if r.Header.Get("Authorization") != "Bearer "+a.Token {
		w.WriteHeader(401)
		return
	}
	switch r.URL.Path {
	case "/api/v2/monitor/system/status":
		json.NewEncoder(w).Encode(map[string]any{"version": a.Versao, "serial": "FGT60FTK00000001", "build": 1639,
			"results": map[string]string{"model_name": "FortiGate", "model_number": "60F"}})
	case "/api/v2/monitor/system/config/backup":
		if a.Negar != 0 {
			w.WriteHeader(a.Negar)
			return
		}
		if (r.Method == http.MethodPost) != a.SoPost || r.URL.Query().Get("scope") != "global" {
			w.WriteHeader(405)
			return
		}
		c := a.F.Configuracao()
		if a.F.Truncar {
			c = c[:len(c)/2]
		}
		if a.F.Cortar {
			w.Header().Set("Content-Length", "99999999")
		}
		io.WriteString(w, strings.ReplaceAll(c, "\n", "\r\n"))
	default:
		w.WriteHeader(404)
	}
}
