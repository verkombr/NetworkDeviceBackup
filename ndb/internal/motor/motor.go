// Package motor executa os backups: fila, limites, tentativas e agenda.
package motor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/cofre"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/fortigate"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/versoes"
)

type Motor struct {
	B       *banco.Banco
	C       *cofre.Cofre
	V       *versoes.Deposito
	Limites fortigate.Limites
	Pausas  []time.Duration // espera antes de cada nova tentativa

	mu      sync.Mutex
	estado  map[int64]string // "fila" ou "rodando"
	vagas   int
	proxies map[int64]int
	muda    *sync.Cond
	ctx     context.Context
	parar   context.CancelFunc
	fechado bool
	wg      sync.WaitGroup
}

func Novo(b *banco.Banco, c *cofre.Cofre, v *versoes.Deposito) *Motor {
	m := &Motor{B: b, C: c, V: v, Limites: fortigate.LimitesPadrao(), Pausas: []time.Duration{5 * time.Second, 20 * time.Second},
		estado: map[int64]string{}, proxies: map[int64]int{}}
	m.muda = sync.NewCond(&m.mu)
	m.ctx, m.parar = context.WithCancel(context.Background())
	return m
}

// Estados devolve o que está na fila ou rodando agora.
func (m *Motor) Estados() map[int64]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := make(map[int64]string, len(m.estado))
	for k, v := range m.estado {
		r[k] = v
	}
	return r
}

// Enfileirar agenda um backup imediato. Devolve falso se ele já estava na fila.
func (m *Motor) Enfileirar(id int64, origem string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.fechado || m.estado[id] != "" {
		return false
	}
	m.estado[id] = "fila"
	m.wg.Add(1)
	go m.trabalhar(id, origem)
	return true
}

func (m *Motor) EnfileirarTodos(origem string) (int, error) {
	l, err := m.B.Firewalls(`WHERE f.ativo=1`)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, f := range l {
		if m.Enfileirar(f.ID, origem) {
			n++
		}
	}
	return n, nil
}

// Encerrar descarta a fila e espera os backups em andamento, até o prazo.
func (m *Motor) Encerrar(prazo time.Duration) {
	m.mu.Lock()
	m.fechado = true
	m.muda.Broadcast()
	m.mu.Unlock()
	fim := make(chan struct{})
	go func() { m.wg.Wait(); close(fim) }()
	select {
	case <-fim:
	case <-time.After(prazo):
		m.parar()
		<-fim
	}
	m.parar()
}

func (m *Motor) trabalhar(id int64, origem string) {
	defer m.wg.Done()
	var proxy int64
	ocupou := false
	defer func() {
		if e := recover(); e != nil {
			slog.Error("erro interno no backup", "firewall", id, "erro", e, "pilha", string(debug.Stack()))
		}
		m.mu.Lock()
		delete(m.estado, id)
		if ocupou {
			m.vagas--
			m.proxies[proxy]--
		}
		m.muda.Broadcast()
		m.mu.Unlock()
	}()
	fw, err := m.B.Firewall(id)
	if err != nil {
		return
	}
	cfg, err := m.B.Config()
	if err != nil {
		slog.Error("lendo ajustes", "erro", err)
		return
	}
	var px *banco.Proxy
	limite := 0
	if fw.ProxyID != 0 {
		p, err := m.B.Proxy(fw.ProxyID)
		if err != nil {
			slog.Error("lendo proxy", "firewall", fw.Nome, "erro", err)
			return
		}
		px, proxy, limite = &p, p.ID, max(1, p.Simultaneos)
	}
	// Quem espera vaga no proxy não segura vaga geral: um proxy lento não atrasa os outros.
	m.mu.Lock()
	for !m.fechado && (m.vagas >= max(1, cfg.Simultaneos) || (px != nil && m.proxies[proxy] >= limite)) {
		m.muda.Wait()
	}
	if m.fechado {
		m.mu.Unlock()
		return
	}
	m.vagas++
	m.proxies[proxy]++
	ocupou = true
	m.estado[id] = "rodando"
	m.mu.Unlock()

	ini := time.Now()
	status, msg, r := m.executar(fw, px, cfg, origem)
	dur := time.Since(ini).Milliseconds()
	slog.Info("backup", "firewall", fw.Nome, "status", status, "mensagem", msg, "duracao_ms", dur)
	m.registrar(fw, status, msg, r, ini.Unix(), dur, origem)
}

func (m *Motor) registrar(fw banco.Firewall, status, msg string, r fortigate.Resultado, quando, dur int64, origem string) {
	if _, err := m.B.Exec(`INSERT INTO execucoes(firewall_id,quando,duracao,status,mensagem,origem) VALUES(?,?,?,?,?,?)`,
		fw.ID, quando, dur, status, msg, origem); err != nil {
		slog.Error("gravando execução", "firewall", fw.Nome, "erro", err)
	}
	q := `UPDATE firewalls SET status=?,mensagem=?,tentado=?,duracao=?`
	args := []any{status, msg, quando, dur}
	if status != banco.Falha {
		q += `,ok_em=?,modelo=?,versao=?,serial=?,chave_nova=''`
		args = append(args, time.Now().Unix(), r.Modelo, r.Versao, r.Serial)
	}
	if _, err := m.B.Exec(q+` WHERE id=?`, append(args, fw.ID)...); err != nil {
		slog.Error("gravando status", "firewall", fw.Nome, "erro", err)
	}
}

func (m *Motor) executar(fw banco.Firewall, px *banco.Proxy, cfg banco.Config, origem string) (string, string, fortigate.Resultado) {
	var r fortigate.Resultado
	falha := func(err error) (string, string, fortigate.Resultado) { return banco.Falha, err.Error(), r }
	api := fw.Metodo == banco.API
	d := fortigate.Destino{Nome: fw.Nome, Host: fw.Host, Porta: fw.Porta, Usuario: cfg.Usuario, Chaves: chavesDe(fw.Chaves, api)}
	if fw.Usuario != "" {
		d.Usuario = fw.Usuario
	}
	senha := cfg.Senha
	if fw.Senha != "" {
		senha = fw.Senha
	}
	if api {
		d.Porta, d.Usuario, senha = fw.PortaAPI, "", fw.Token
	}
	var err error
	if d.Senha, err = m.C.Decifrar(senha); err != nil {
		return falha(err)
	}
	if api && d.Senha == "" {
		return falha(errors.New("falta o token da API: edite este firewall"))
	}
	if !api && (d.Usuario == "" || d.Senha == "") {
		return falha(errors.New("falta usuário ou senha: defina a credencial padrão em Ajustes ou uma própria neste firewall"))
	}
	var pd *fortigate.Destino
	if px != nil {
		pd = &fortigate.Destino{Nome: px.Nome, Host: px.Host, Porta: px.Porta, Usuario: px.Usuario, Chaves: px.Chaves}
		if pd.Senha, err = m.C.Decifrar(px.Senha); err != nil {
			return falha(fmt.Errorf("proxy %s: %w", px.Nome, err))
		}
	}
	for i := 0; ; i++ {
		if api {
			r, err = fortigate.ColetarAPI(m.ctx, d, pd, m.Limites)
		} else {
			r, err = fortigate.Coletar(m.ctx, d, pd, m.Limites, cfg.AjustarConsole)
		}
		m.aprender(fw, px, r)
		if err == nil {
			break
		}
		var el *fortigate.ErroLogin
		var ec *fortigate.ErroChave
		if errors.As(err, &ec) {
			tab, id := "firewalls", fw.ID
			if ec.Proxy {
				tab, id = "proxies", px.ID
			}
			m.B.Exec(`UPDATE `+tab+` SET chave_nova=? WHERE id=?`, ec.Digest, id)
			return falha(err)
		}
		if errors.As(err, &el) || m.ctx.Err() != nil || i >= len(m.Pausas) {
			return falha(err)
		}
		slog.Warn("nova tentativa", "firewall", fw.Nome, "tentativa", i+2, "erro", err)
		select {
		case <-time.After(m.Pausas[i]):
		case <-m.ctx.Done():
			return falha(m.ctx.Err())
		}
	}
	status, msg, err := m.Guardar(fw.ID, r.Config, origem, fw.Metodo)
	if err != nil {
		return falha(err)
	}
	return status, msg, r
}

// chavesDe separa os certificados da API das chaves SSH.
func chavesDe(l []string, api bool) (r []string) {
	for _, c := range l {
		if strings.HasPrefix(c, fortigate.PrefixoTLS) == api {
			r = append(r, c)
		}
	}
	return
}

// aprender registra a chave SSH ou o certificado do primeiro contato bem-sucedido.
func (m *Motor) aprender(fw banco.Firewall, px *banco.Proxy, r fortigate.Resultado) {
	if r.ChaveFirewall != "" && len(chavesDe(fw.Chaves, fw.Metodo == banco.API)) == 0 {
		m.B.Exec(`UPDATE firewalls SET chaves=? WHERE id=? AND chaves=?`, banco.Texto(append(slices.Clone(fw.Chaves), r.ChaveFirewall)), fw.ID, banco.Texto(fw.Chaves))
	}
	if px != nil && r.ChaveProxy != "" {
		if len(px.Chaves) == 0 {
			m.B.Exec(`UPDATE proxies SET chaves=? WHERE id=? AND chaves='[]'`, banco.Texto([]string{r.ChaveProxy}), px.ID)
		} else if px.ChaveNova != "" && slices.Contains(px.Chaves, r.ChaveProxy) {
			m.B.Exec(`UPDATE proxies SET chave_nova='' WHERE id=?`, px.ID)
		}
	}
}

func Resumo(mascarado string) string {
	h := sha256.Sum256([]byte(mascarado))
	return hex.EncodeToString(h[:])
}

// Guardar cria uma versão se a configuração mudou de verdade.
func (m *Motor) Guardar(id int64, config, origem, metodo string) (status, msg string, err error) {
	masc := fortigate.Mascarar(config)
	res := Resumo(masc)
	ult, err := m.B.UltimaVersao(id)
	if err != nil {
		return "", "", err
	}
	if ult != nil && ult.Mascara == res {
		return banco.OK, "Sem mudanças", m.V.Ultimo(id, config)
	}
	status, msg = banco.OK, "Primeira versão"
	mais, menos := strings.Count(masc, "\n"), 0
	if ult != nil && ult.Metodo != metodo {
		// O arquivo da API e a saída do SSH têm formatos diferentes: comparar não diria nada.
		msg = "Primeira versão pela API"
		if metodo != banco.API {
			msg = "Primeira versão de volta ao SSH"
		}
		mais, menos = 0, 0
	} else if ult != nil {
		ant, err := m.V.Ler(id, ult.Hash)
		if err != nil {
			return "", "", err
		}
		if _, mais, menos, err = m.V.Comparar(id, fortigate.Mascarar(ant), masc); err != nil {
			return "", "", err
		}
		msg = fmt.Sprintf("Nova versão: +%d −%d linhas", mais, menos)
		if int64(len(config)) < ult.Tamanho*6/10 {
			status = banco.Alerta
			msg = fmt.Sprintf("Configuração encolheu de %d para %d KB; confira se é esperado", ult.Tamanho/1024, len(config)/1024)
		}
	}
	agora := time.Now()
	h, err := m.V.Gravar(id, config, "Backup "+origem+"\n\n"+msg, agora)
	if err != nil {
		return "", "", err
	}
	_, err = m.B.Exec(`INSERT INTO versoes(firewall_id,hash,mascara,quando,tamanho,mais,menos,origem,metodo) VALUES(?,?,?,?,?,?,?,?,?)`,
		id, h, res, agora.Unix(), len(config), mais, menos, origem, metodo)
	return status, msg, err
}

// Agenda dispara o backup diário na hora marcada. Se o serviço estava parado
// nesse horário, o backup do dia roda assim que ele volta.
func (m *Motor) Agenda() {
	t := time.NewTicker(20 * time.Second)
	defer t.Stop()
	for {
		m.verificarAgenda(time.Now())
		m.verificarResumo(time.Now())
		select {
		case <-t.C:
		case <-m.ctx.Done():
			return
		}
	}
}

func (m *Motor) verificarAgenda(agora time.Time) bool {
	c, err := m.B.Config()
	if err != nil {
		slog.Error("agenda", "erro", err)
		return false
	}
	dia := agora.Format("2006-01-02")
	if !c.AgendaAtiva || c.UltimaAgenda == dia || agora.Format("15:04") < c.AgendaHora {
		return false
	}
	if err := m.B.Definir("ultima_agenda", dia); err != nil {
		slog.Error("agenda", "erro", err)
		return false
	}
	n, err := m.EnfileirarTodos("agendado")
	slog.Info("backup diário iniciado", "firewalls", n, "erro", err)
	m.B.Exec(`DELETE FROM execucoes WHERE quando<?`, agora.AddDate(0, 0, -180).Unix())
	m.B.Exec(`DELETE FROM sessoes WHERE expira<?`, agora.Unix())
	return true
}
