package fortigate

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// PrefixoTLS distingue, na lista de chaves aceitas, um certificado de uma chave SSH.
const PrefixoTLS = "TLS "

const maxConfig = 64 << 20

// ColetarAPI baixa o backup oficial pela API REST. Em fw, Porta é a do HTTPS e Senha é o token.
// O certificado é conferido antes de o token ser enviado: FortiGates costumam usar certificado
// próprio, então vale o que foi visto no primeiro contato.
func ColetarAPI(ctx context.Context, fw Destino, px *Destino, l Limites) (r Resultado, err error) {
	ctx, cancela := context.WithTimeout(ctx, l.Total)
	defer cancela()
	defer func() {
		if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("a coleta passou do limite de %s", l.Total)
		}
	}()
	discar, fechar, err := rota(ctx, px, l, &r)
	if err != nil {
		return r, err
	}
	defer fechar()

	tr := &http.Transport{
		DialContext:           func(ctx context.Context, _, e string) (net.Conn, error) { return discar(ctx, e) },
		TLSHandshakeTimeout:   l.Login,
		ResponseHeaderTimeout: l.Silencio,
		MaxConnsPerHost:       1,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, // a conferência é feita abaixo, pela impressão digital
			MinVersion:         tls.VersionTLS12,
			VerifyConnection: func(cs tls.ConnectionState) error {
				h := sha256.Sum256(cs.PeerCertificates[0].Raw)
				vista := PrefixoTLS + "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
				if len(fw.Chaves) > 0 && !slices.Contains(fw.Chaves, vista) {
					return &ErroChave{TLS: true, Onde: fw.Nome, Digest: vista}
				}
				r.ChaveFirewall = vista
				return nil
			},
		},
	}
	defer tr.CloseIdleConnections()
	cli := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	pedir := func(metodo, caminho string) (int, []byte, error) {
		q, err := http.NewRequestWithContext(ctx, metodo, "https://"+fw.endereco()+caminho, nil)
		if err != nil {
			return 0, nil, err
		}
		q.Header.Set("Authorization", "Bearer "+fw.Senha)
		res, err := cli.Do(q)
		if err != nil {
			var ec *ErroChave
			if errors.As(err, &ec) {
				return 0, nil, ec
			}
			var eu *url.Error
			if errors.As(err, &eu) {
				err = eu.Err // sem repetir o endereço inteiro na mensagem
			}
			return 0, nil, fmt.Errorf("API: %w", err)
		}
		defer res.Body.Close()
		// Uma leitura parada por tempo demais encerra a coleta.
		parada := time.AfterFunc(l.Silencio, cancela)
		defer parada.Stop()
		b, err := io.ReadAll(io.LimitReader(leitura{res.Body, func() { parada.Reset(l.Silencio) }}, maxConfig+1))
		if err == nil && len(b) > maxConfig {
			err = errors.New("a resposta passou do tamanho máximo")
		}
		if err != nil {
			return res.StatusCode, nil, fmt.Errorf("a API de %s interrompeu a resposta: %w", fw.Nome, err)
		}
		switch res.StatusCode {
		case http.StatusUnauthorized:
			return res.StatusCode, nil, &ErroLogin{Motivo: "Token recusado por " + fw.Nome + ". Confira o token e se o trusthost libera o IP de origem"}
		case http.StatusForbidden:
			return res.StatusCode, nil, &ErroLogin{Motivo: "O token não tem permissão em " + fw.Nome + ". O usuário da API precisa do perfil super_admin"}
		}
		return res.StatusCode, b, nil
	}

	cod, b, err := pedir(http.MethodGet, "/api/v2/monitor/system/status")
	if err != nil {
		return r, err
	}
	var st struct {
		Versao  string `json:"version"`
		Serial  string `json:"serial"`
		Build   int    `json:"build"`
		Results struct {
			Modelo string `json:"model_name"`
			Numero string `json:"model_number"`
		} `json:"results"`
	}
	if cod == 200 && json.Unmarshal(b, &st) == nil {
		r.Serial = st.Serial
		r.Versao = strings.TrimPrefix(st.Versao, "v")
		if st.Build > 0 {
			r.Versao += fmt.Sprintf(" build%d", st.Build)
		}
		r.Modelo = st.Results.Modelo
		if st.Results.Numero != "" {
			r.Modelo += "-" + st.Results.Numero
		}
	}

	// O FortiOS trocou GET por POST neste endereço nas versões novas.
	metodos := []string{http.MethodGet, http.MethodPost}
	var maior, menor int
	if fmt.Sscanf(r.Versao, "%d.%d", &maior, &menor); maior > 7 || maior == 7 && menor >= 4 {
		slices.Reverse(metodos)
	}
	for _, m := range metodos {
		if cod, b, err = pedir(m, "/api/v2/monitor/system/config/backup?scope=global"); err != nil {
			return r, err
		}
		if cod != http.StatusMethodNotAllowed && cod != http.StatusNotFound && cod != http.StatusBadRequest {
			break
		}
	}
	if cod != http.StatusOK {
		return r, fmt.Errorf("a API de %s respondeu %d ao pedido de backup", fw.Nome, cod)
	}
	r.Config = strings.TrimRight(strings.ReplaceAll(string(b), "\r", ""), " \n") + "\n"
	return r, Validar(r.Config)
}

// leitura avisa a cada trecho recebido.
type leitura struct {
	io.Reader
	chegou func()
}

func (l leitura) Read(b []byte) (int, error) {
	n, err := l.Reader.Read(b)
	if n > 0 {
		l.chegou()
	}
	return n, err
}
