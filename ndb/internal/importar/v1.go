// Package importar traz cadastro e histórico do FortiBackup v1, sem alterar nada nele.
package importar

import (
	"bufio"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/banco"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/cofre"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/fortigate"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/motor"
	"github.com/verkombr/NetworkDeviceBackup/ndb/internal/versoes"
)

func V1(b *banco.Banco, c *cofre.Cofre, d *versoes.Deposito, caminhoDB, pastaGit string, diz func(string, ...any)) error {
	if _, err := os.Stat(caminhoDB); err != nil {
		return err
	}
	v1, err := sql.Open("sqlite3", "file:"+(&url.URL{Path: caminhoDB}).EscapedPath()+"?mode=ro&_busy_timeout=15000")
	if err != nil {
		return err
	}
	defer v1.Close()
	arquivos, err := cadastro(b, c, v1, diz)
	if err != nil {
		return fmt.Errorf("cadastro (nada foi importado): %w", err)
	}
	if pastaGit == "" {
		return nil
	}
	return historico(b, d, pastaGit, arquivos, diz)
}

// cadastro devolve arquivo da v1 -> ids na base nova.
func cadastro(b *banco.Banco, c *cofre.Cofre, v1 *sql.DB, diz func(string, ...any)) (map[string][]int64, error) {
	tx, err := b.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	grupos, proxies := map[int64]int64{}, map[int64]int64{}
	arquivos := map[string][]int64{}

	q, err := v1.Query("SELECT id,name FROM `group`")
	if err != nil {
		return nil, err
	}
	for q.Next() {
		var id, novo int64
		var nome string
		if err := q.Scan(&id, &nome); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO grupos(nome) VALUES(?)`, nome); err != nil {
			return nil, err
		}
		if err := tx.QueryRow(`SELECT id FROM grupos WHERE nome=?`, nome).Scan(&novo); err != nil {
			return nil, err
		}
		grupos[id] = novo
	}
	if err := q.Err(); err != nil {
		return nil, err
	}

	q, err = v1.Query("SELECT id,COALESCE(name,''),COALESCE(ip,''),COALESCE(user,''),COALESCE(password,''),COALESCE(port,22) FROM proxy")
	if err != nil {
		return nil, err
	}
	novosP, novosF := 0, 0
	for q.Next() {
		var id, novo int64
		var porta int
		var nome, ip, u, s string
		if err := q.Scan(&id, &nome, &ip, &u, &s, &porta); err != nil {
			return nil, err
		}
		err := tx.QueryRow(`SELECT id FROM proxies WHERE v1_id=?`, id).Scan(&novo)
		if errors.Is(err, sql.ErrNoRows) {
			r, err := tx.Exec(`INSERT INTO proxies(v1_id,nome,host,porta,usuario,senha) VALUES(?,?,?,?,?,?)`, id, nome, strings.TrimSpace(ip), porta, u, c.Cifrar(s))
			if err != nil {
				return nil, fmt.Errorf("proxy %s: %w", nome, err)
			}
			novo, _ = r.LastInsertId()
			novosP++
		} else if err != nil {
			return nil, err
		}
		proxies[id] = novo
	}
	if err := q.Err(); err != nil {
		return nil, err
	}

	q, err = v1.Query(`SELECT id,name,ip,COALESCE(port,22),group_id,COALESCE(proxy_id,0),COALESCE(custom_user,''),COALESCE(custom_password,'') FROM firewall`)
	if err != nil {
		return nil, err
	}
	for q.Next() {
		var id, g, p, novo int64
		var porta int
		var nome, ip, u, s string
		if err := q.Scan(&id, &nome, &ip, &porta, &g, &p, &u, &s); err != nil {
			return nil, err
		}
		err := tx.QueryRow(`SELECT id FROM firewalls WHERE v1_id=?`, id).Scan(&novo)
		if errors.Is(err, sql.ErrNoRows) {
			gid := grupos[g]
			if gid == 0 {
				gid = 1
			}
			var pid any
			if p != 0 {
				if proxies[p] == 0 {
					return nil, fmt.Errorf("firewall %s usa um proxy que não existe mais na v1", nome)
				}
				pid = proxies[p]
			}
			r, err := tx.Exec(`INSERT INTO firewalls(v1_id,nome,host,porta,grupo_id,proxy_id,usuario,senha,mensagem) VALUES(?,?,?,?,?,?,?,?,?)`,
				id, nome, strings.TrimSpace(ip), porta, gid, pid, u, c.Cifrar(s), "Importado da v1; aguardando o primeiro backup")
			if err != nil {
				return nil, fmt.Errorf("firewall %s: %w", nome, err)
			}
			novo, _ = r.LastInsertId()
			novosF++
		} else if err != nil {
			return nil, err
		}
		a := nome + "_" + ip + ".conf"
		arquivos[a] = append(arquivos[a], novo)
	}
	if err := q.Err(); err != nil {
		return nil, err
	}

	var u, s string
	err = v1.QueryRow(`SELECT COALESCE(default_user,''),COALESCE(default_password,'') FROM global_settings ORDER BY id LIMIT 1`).Scan(&u, &s)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// Reimportar não desfaz uma credencial já alterada no sistema novo.
	if u != "" {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO config VALUES('usuario',?),('senha',?)`, u, c.Cifrar(s)); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	diz("Cadastro: %d firewalls e %d proxies novos (%d firewalls na v1).", novosF, novosP, contar(arquivos))
	return arquivos, nil
}

func contar(m map[string][]int64) (n int) {
	for _, l := range m {
		n += len(l)
	}
	return
}

type revisao struct {
	blob   string
	quando int64
}

func gitV1(pasta string, args ...string) *exec.Cmd {
	// safe.directory: a pasta da v1 pertence a outro usuário e aqui só é lida.
	cmd := exec.Command("git", append([]string{"-c", "safe.directory=*", "-c", "core.quotePath=false", "-C", pasta}, args...)...)
	cmd.Env = append(versoes.Ambiente(time.Now()), "GIT_OPTIONAL_LOCKS=0")
	cmd.Stderr = os.Stderr
	return cmd
}

func historico(b *banco.Banco, d *versoes.Deposito, pasta string, arquivos map[string][]int64, diz func(string, ...any)) error {
	diz("Lendo o histórico da v1 (uma passada só; pode levar alguns minutos)...")
	cmd := gitV1(pasta, "log", "--reverse", "--no-renames", "--no-abbrev", "--raw", "--format=%x01%ct")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	revs := map[string][]revisao{}
	var quando int64
	sc := bufio.NewScanner(out)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "\x01") {
			quando, _ = strconv.ParseInt(l[1:], 10, 64)
			continue
		}
		meta, nome, ok := strings.Cut(l, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 5 || !strings.HasPrefix(l, ":") || f[4] == "D" {
			continue
		}
		revs[nome] = append(revs[nome], revisao{f[3], quando})
	}
	if err := sc.Err(); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		return err
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("lendo o git da v1: %w", err)
	}

	lote := gitV1(pasta, "cat-file", "--batch")
	in, err := lote.StdinPipe()
	if err != nil {
		return err
	}
	saida, err := lote.StdoutPipe()
	if err != nil {
		return err
	}
	if err := lote.Start(); err != nil {
		return err
	}
	defer func() { in.Close(); lote.Wait() }()
	leitor := bufio.NewReaderSize(saida, 1<<20)
	ler := func(h string) (string, error) {
		if _, err := fmt.Fprintln(in, h); err != nil {
			return "", err
		}
		c, err := leitor.ReadString('\n')
		if err != nil {
			return "", err
		}
		f := strings.Fields(c)
		if len(f) != 3 || f[1] != "blob" {
			return "", fmt.Errorf("objeto %s: %s", h, strings.TrimSpace(c))
		}
		n, err := strconv.Atoi(f[2])
		if err != nil {
			return "", err
		}
		buf := make([]byte, n+1)
		if _, err := io.ReadFull(leitor, buf); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	}

	nomes := make([]string, 0, len(arquivos))
	for n := range arquivos {
		nomes = append(nomes, n)
	}
	sort.Strings(nomes)
	var lidas, criadas int
	var semHist, suspeitos []string
	for i, nome := range nomes {
		l := revs[nome]
		delete(revs, nome)
		if len(l) == 0 {
			semHist = append(semHist, nome)
			continue
		}
		sort.SliceStable(l, func(a, b int) bool { return l[a].quando < l[b].quando })
		for _, id := range arquivos[nome] {
			if u, err := b.UltimaVersao(id); err != nil {
				return err
			} else if u != nil {
				continue // já tem histórico: não mistura
			}
			n, ult, err := importarUm(b, d, id, l, ler)
			if err != nil {
				return fmt.Errorf("%s: %w", nome, err)
			}
			lidas += len(l)
			criadas += n
			if err := fortigate.Validar(ult); err != nil {
				suspeitos = append(suspeitos, nome+": "+err.Error())
			}
		}
		if (i+1)%20 == 0 || i+1 == len(nomes) {
			diz("  %d de %d firewalls", i+1, len(nomes))
		}
	}
	diz("Histórico: %d gravações da v1 viraram %d versões com mudança real.", lidas, criadas)
	listar := func(t string, l []string) {
		if len(l) > 0 {
			diz("%s (%d):", t, len(l))
			for _, x := range l {
				diz("  %s", x)
			}
		}
	}
	listar("Sem histórico na v1", semHist)
	listar("Último backup da v1 parece incompleto", suspeitos)
	var orfaos []string
	for n, l := range revs {
		orfaos = append(orfaos, fmt.Sprintf("%s (%d versões)", n, len(l)))
	}
	sort.Strings(orfaos)
	listar("Arquivos de nomes antigos ou firewalls excluídos; continuam só na v1", orfaos)
	return nil
}

func importarUm(b *banco.Banco, d *versoes.Deposito, id int64, l []revisao, ler func(string) (string, error)) (int, string, error) {
	type meta struct {
		mascara     string
		tam         int
		quando      int64
		mais, menos int
	}
	var ms []meta
	var ultimaMasc, ultimo string
	i := 0
	// Sobra de uma importação interrompida: não há versão registrada, pode recomeçar.
	if err := d.Apagar(id); err != nil {
		return 0, "", err
	}
	hs, err := d.Importar(id, func() (*versoes.Importada, error) {
		for ; i < len(l); i++ {
			c, err := ler(l[i].blob)
			if err != nil {
				return nil, err
			}
			ultimo = c
			m := fortigate.Mascarar(c)
			if m == ultimaMasc || !strings.Contains(c, "config ") {
				continue
			}
			mais, menos := contarLinhas(ultimaMasc, m)
			ultimaMasc = m
			ms = append(ms, meta{motor.Resumo(m), len(c), l[i].quando, mais, menos})
			r := &versoes.Importada{Conteudo: c, Mensagem: "Importado da v1", Quando: time.Unix(l[i].quando, 0)}
			i++
			return r, nil
		}
		return nil, nil
	})
	if err != nil {
		d.Apagar(id)
		return 0, "", err
	}
	indexar := func() error {
		tx, err := b.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for k, m := range ms {
			if _, err := tx.Exec(`INSERT INTO versoes(firewall_id,hash,mascara,quando,tamanho,mais,menos,origem) VALUES(?,?,?,?,?,?,?,'v1')`,
				id, hs[k], m.mascara, m.quando, m.tam, m.mais, m.menos); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	if err := indexar(); err != nil {
		d.Apagar(id) // sem índice, o repositório ficaria órfão e impediria nova tentativa
		return 0, "", err
	}
	return len(ms), ultimo, nil
}

// contarLinhas aproxima a diferença sem considerar a ordem; basta para o resumo do histórico importado.
func contarLinhas(a, b string) (mais, menos int) {
	n := map[string]int{}
	for l := range strings.SplitSeq(a, "\n") {
		n[l]--
	}
	for l := range strings.SplitSeq(b, "\n") {
		n[l]++
	}
	for _, v := range n {
		if v > 0 {
			mais += v
		} else {
			menos -= v
		}
	}
	return
}
