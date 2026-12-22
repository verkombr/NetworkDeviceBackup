package fortigate

import (
	"errors"
	"regexp"
	"strings"
)

// Validar recusa configurações vazias, com erro de permissão ou cortadas no meio.
func Validar(c string) error {
	ini := c[:min(len(c), 400)]
	switch {
	case reErro.MatchString(ini):
		return errors.New("o firewall recusou o comando; confira as permissões do usuário de backup")
	case !strings.Contains(c, "config system global"):
		return errors.New("a configuração veio sem \"config system global\"; confira as permissões do usuário de backup")
	}
	t := strings.TrimRight(c, " \n")
	if t[strings.LastIndexByte(t, '\n')+1:] != "end" {
		return errors.New("a configuração chegou incompleta (não termina em \"end\")")
	}
	return nil
}

var (
	reENC     = regexp.MustCompile(`\bENC [A-Za-z0-9+/=]+`)
	reChave   = regexp.MustCompile(`(?s)-----BEGIN ([A-Z ]*)PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
	reVolatil = regexp.MustCompile(`(?m)^(#conf_file_ver=|\s*set lastupdate ).*$`)
)

// Mascarar esconde segredos e trechos que o FortiOS muda a cada leitura (ele cifra as
// senhas de novo toda vez). É a base para decidir se houve mudança e para comparar versões.
func Mascarar(c string) string {
	c = strings.TrimRight(c, " \r\n") + "\n"
	c = reENC.ReplaceAllString(c, "ENC <oculto>")
	c = reChave.ReplaceAllString(c, "<chave privada oculta>")
	return reVolatil.ReplaceAllString(c, "${1}<ignorado>")
}
