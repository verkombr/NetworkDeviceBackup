package web

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
)

// Situações enviadas ao Zabbix; os números estão no mapa de valores do template.
var codigoSituacao = map[string]int{"novo": 0, "ok": 1, "alerta": 2, "falha": 3, "atrasado": 4}

type zResumo struct {
	Total     int   `json:"total"`
	EmDia     int   `json:"em_dia"`
	Falhas    int   `json:"falhas"`
	Atrasados int   `json:"atrasados"`
	Alertas   int   `json:"alertas"`
	SemBackup int   `json:"sem_backup"`
	Fila      int   `json:"fila"`
	Mudaram   int   `json:"mudaram_24h"`
	Tamanho   int64 `json:"tamanho_total"`
	Rotina    int   `json:"rotina_ativa"`
}

type zFirewall struct {
	ID       int64  `json:"id"`
	Nome     string `json:"nome"`
	Grupo    string `json:"grupo"`
	Situacao int    `json:"situacao"`
	Idade    *int64 `json:"idade,omitempty"` // segundos desde o último backup bom
	Duracao  int64  `json:"duracao_ms"`
	Tamanho  int64  `json:"tamanho"`
	Versoes  int    `json:"versoes"`
	Modelo   string `json:"modelo"`
	FortiOS  string `json:"fortios"`
	Mensagem string `json:"mensagem"`
}

func (s *Servidor) zabbix(w http.ResponseWriter, r *http.Request) {
	if !s.tokenOK(w, r) {
		return
	}
	falhou := func(err error) bool {
		if err != nil {
			http.Error(w, "banco indisponível", 503)
		}
		return err != nil
	}
	l, err := s.M.B.Firewalls("WHERE f.ativo=1")
	if falhou(err) {
		return
	}
	c, err := s.M.B.Config()
	if falhou(err) {
		return
	}
	agora := time.Now().Unix()
	type hist struct {
		n       int
		tamanho int64
		ultima  int64
	}
	hs := map[int64]hist{}
	// No SQLite, "tamanho" acompanha a linha do max(quando).
	q, err := s.M.B.Query(`SELECT firewall_id,count(*),tamanho,max(quando) FROM versoes GROUP BY firewall_id`)
	if falhou(err) {
		return
	}
	defer q.Close()
	for q.Next() {
		var id int64
		var h hist
		if falhou(q.Scan(&id, &h.n, &h.tamanho, &h.ultima)) {
			return
		}
		hs[id] = h
	}
	if falhou(q.Err()) {
		return
	}
	res := zResumo{Fila: len(s.M.Estados())}
	if c.AgendaAtiva {
		res.Rotina = 1
	}
	fs := []zFirewall{}
	for _, f := range l {
		h := hs[f.ID]
		z := zFirewall{ID: f.ID, Nome: f.Nome, Grupo: f.Grupo, Duracao: f.Duracao, Tamanho: h.tamanho, Versoes: h.n,
			Modelo: f.Modelo, FortiOS: f.Versao, Mensagem: f.Mensagem, Situacao: codigoSituacao[situacao(f)]}
		if f.OkEm > 0 {
			i := max(0, agora-f.OkEm)
			z.Idade = &i
		} else {
			res.SemBackup++
		}
		res.Total++
		if atrasado(f) {
			res.Atrasados++
		} else {
			res.EmDia++
		}
		switch f.Status {
		case banco.Falha:
			res.Falhas++
		case banco.Alerta:
			res.Alertas++
		}
		if h.n > 1 && agora-h.ultima < 86400 {
			res.Mudaram++
		}
		res.Tamanho += h.tamanho
		fs = append(fs, z)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	json.NewEncoder(w).Encode(map[string]any{"resumo": res, "firewalls": fs})
}

func situacao(f banco.Firewall) string {
	switch {
	case !f.Ativo:
		return "pausado"
	case f.Status == banco.Falha || f.Status == banco.Alerta:
		return f.Status
	case f.Status == "":
		return "novo"
	case atrasado(f):
		return "atrasado"
	}
	return "ok"
}
