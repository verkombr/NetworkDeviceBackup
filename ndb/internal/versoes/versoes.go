// Package versoes guarda as configurações em Git, com um repositório por firewall.
// Assim dois backups nunca disputam o mesmo índice e o histórico de um equipamento
// abre na hora, mesmo com anos de versões dos outros.
package versoes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	arquivo   = "config.conf"
	refUltimo = "refs/ndb/ultimo"
)

type Deposito struct {
	raiz   string
	travas sync.Map
}

func Novo(raiz string) (*Deposito, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return nil, errors.New("o git não está instalado")
	}
	return &Deposito{raiz: raiz}, os.MkdirAll(raiz, 0o700)
}

func (d *Deposito) Pasta(id int64) string { return filepath.Join(d.raiz, fmt.Sprintf("%d.git", id)) }

func (d *Deposito) travar(id int64) func() {
	m, _ := d.travas.LoadOrStore(id, &sync.Mutex{})
	m.(*sync.Mutex).Lock()
	return m.(*sync.Mutex).Unlock
}

func (d *Deposito) git(id int64, quando time.Time, entrada string, args ...string) (string, error) {
	ctx, c := context.WithTimeout(context.Background(), 5*time.Minute)
	defer c()
	cmd := exec.CommandContext(ctx, "git", append([]string{"--git-dir=" + d.Pasta(id)}, args...)...)
	cmd.Env = Ambiente(quando)
	cmd.Stdin = strings.NewReader(entrada)
	var out, er bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &er
	if err := cmd.Run(); err != nil {
		return out.String(), fmt.Errorf("git %s: %w: %s", args[0], err, strings.TrimSpace(er.String()))
	}
	return out.String(), nil
}

// Ambiente isola o git das configurações da máquina.
func Ambiente(quando time.Time) []string {
	dt := strconv.FormatInt(quando.Unix(), 10) + " -0300"
	return []string{
		"PATH=" + os.Getenv("PATH"), "LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=ndb", "GIT_AUTHOR_EMAIL=ndb@localhost", "GIT_AUTHOR_DATE=" + dt,
		"GIT_COMMITTER_NAME=ndb", "GIT_COMMITTER_EMAIL=ndb@localhost", "GIT_COMMITTER_DATE=" + dt,
	}
}

func (d *Deposito) Iniciar(id int64) error {
	if _, err := os.Stat(filepath.Join(d.Pasta(id), "HEAD")); err == nil {
		return nil
	}
	_, err := d.git(id, time.Now(), "", "init", "-q", "--bare", "--initial-branch=main")
	return err
}

func (d *Deposito) blob(id int64, c string) (string, error) {
	h, err := d.git(id, time.Now(), c, "hash-object", "-w", "--stdin")
	return strings.TrimSpace(h), err
}

// Gravar cria uma versão nova e devolve o commit.
func (d *Deposito) Gravar(id int64, conteudo, mensagem string, quando time.Time) (string, error) {
	defer d.travar(id)()
	if err := d.Iniciar(id); err != nil {
		return "", err
	}
	b, err := d.blob(id, conteudo)
	if err != nil {
		return "", err
	}
	arv, err := d.git(id, quando, "100644 blob "+b+"\t"+arquivo+"\n", "mktree")
	if err != nil {
		return "", err
	}
	args := []string{"commit-tree", strings.TrimSpace(arv), "-F", "-"}
	if pai, err := d.git(id, quando, "", "rev-parse", "-q", "--verify", "refs/heads/main"); err == nil {
		args = append(args, "-p", strings.TrimSpace(pai))
	}
	com, err := d.git(id, quando, mensagem+"\n", args...)
	if err != nil {
		return "", err
	}
	com = strings.TrimSpace(com)
	if _, err := d.git(id, quando, "", "update-ref", "refs/heads/main", com); err != nil {
		return "", err
	}
	_, err = d.git(id, quando, "", "update-ref", refUltimo, b)
	return com, err
}

// Ultimo atualiza a cópia mais recente quando nada relevante mudou: ela guarda
// as senhas cifradas atuais, que ficam fora da comparação.
func (d *Deposito) Ultimo(id int64, conteudo string) error {
	defer d.travar(id)()
	b, err := d.blob(id, conteudo)
	if err != nil {
		return err
	}
	if _, err = d.git(id, time.Now(), "", "update-ref", refUltimo, b); err != nil {
		return err
	}
	d.compactar(id)
	return nil
}

func (d *Deposito) compactar(id int64) {
	s, err := d.git(id, time.Now(), "", "count-objects")
	if err != nil {
		return
	}
	if n, _ := strconv.Atoi(strings.Fields(s + " 0")[0]); n >= 24 {
		d.git(id, time.Now(), "", "gc", "-q", "--prune=now")
	}
}

func (d *Deposito) Ler(id int64, commit string) (string, error) {
	return d.git(id, time.Now(), "", "cat-file", "blob", commit+":"+arquivo)
}

func (d *Deposito) LerUltimo(id int64) (string, error) {
	return d.git(id, time.Now(), "", "cat-file", "blob", refUltimo)
}

// Comparar devolve as diferenças em formato unificado e a contagem de linhas.
func (d *Deposito) Comparar(id int64, antes, depois string) (texto string, mais, menos int, err error) {
	defer d.travar(id)()
	a, err := d.blob(id, antes)
	if err != nil {
		return
	}
	b, err := d.blob(id, depois)
	if err != nil {
		return
	}
	if a == b {
		return
	}
	texto, err = d.git(id, time.Now(), "", "diff", "--no-color", "--no-ext-diff", "--text", "-U4", a, b)
	if err != nil {
		return
	}
	if i := strings.Index(texto, "\n@@"); i >= 0 {
		texto = texto[i+1:]
	}
	for l := range strings.SplitSeq(texto, "\n") {
		if strings.HasPrefix(l, "+") {
			mais++
		} else if strings.HasPrefix(l, "-") {
			menos++
		}
	}
	return
}

func (d *Deposito) Apagar(id int64) error {
	defer d.travar(id)()
	return os.RemoveAll(d.Pasta(id))
}

// Verificar confere a integridade do repositório.
func (d *Deposito) Verificar(id int64) error {
	_, err := d.git(id, time.Now(), "", "fsck", "--no-dangling", "--no-progress")
	return err
}

// Importada é uma versão antiga trazida de fora.
type Importada struct {
	Conteudo string
	Mensagem string
	Quando   time.Time
}

// Importar grava muitas versões de uma vez com git fast-import e devolve os commits.
// proxima devolve nil quando acaba.
func (d *Deposito) Importar(id int64, proxima func() (*Importada, error)) ([]string, error) {
	defer d.travar(id)()
	if err := d.Iniciar(id); err != nil {
		return nil, err
	}
	marcas, err := os.CreateTemp("", "ndb-marcas")
	if err != nil {
		return nil, err
	}
	marcas.Close()
	defer os.Remove(marcas.Name())
	cmd := exec.Command("git", "--git-dir="+d.Pasta(id), "fast-import", "--quiet", "--done", "--export-marks="+marcas.Name())
	cmd.Env = Ambiente(time.Now())
	var er bytes.Buffer
	cmd.Stderr = &er
	w, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	n, ultima := 0, ""
	falha := func(err error) ([]string, error) {
		cmd.Process.Kill()
		cmd.Wait()
		return nil, fmt.Errorf("importando histórico: %w %s", err, er.String())
	}
	for {
		v, err := proxima()
		if err != nil {
			return falha(err)
		}
		if v == nil {
			break
		}
		n++
		if _, err = fmt.Fprintf(w, "commit refs/heads/main\nmark :%d\ncommitter ndb <ndb@localhost> %d -0300\ndata %d\n%s\nM 100644 inline %s\ndata %d\n%s\n",
			n, v.Quando.Unix(), len(v.Mensagem), v.Mensagem, arquivo, len(v.Conteudo), v.Conteudo); err != nil {
			return falha(err)
		}
		ultima = v.Conteudo
	}
	if _, err := fmt.Fprint(w, "done\n"); err != nil {
		return falha(err)
	}
	w.Close()
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("importando histórico: %w %s", err, er.String())
	}
	if n == 0 {
		return nil, nil
	}
	b, err := os.ReadFile(marcas.Name())
	if err != nil {
		return nil, err
	}
	r := make([]string, n)
	for l := range strings.Lines(string(b)) {
		var i int
		var h string
		if _, err := fmt.Sscanf(l, ":%d %s", &i, &h); err == nil && i >= 1 && i <= n {
			r[i-1] = h
		}
	}
	h, err := d.blob(id, ultima)
	if err == nil {
		_, err = d.git(id, time.Now(), "", "update-ref", refUltimo, h)
	}
	return r, err
}
