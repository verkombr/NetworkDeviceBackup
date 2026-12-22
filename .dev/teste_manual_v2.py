import time
import logging
import sys
import paramiko
from netmiko import ConnectHandler

# Ativa log na tela
logging.basicConfig(stream=sys.stdout, level=logging.DEBUG)
logger = logging.getLogger("netmiko")

# === SEUS DADOS ===
PROXY_IP = '10.0.0.1'
PROXY_USER = '<USER-PROXY>'
PROXY_PASS = '<SENA-DO-PROXY>'
PROXY_PORT = 22

FW_IP = '10.0.0.254'
FW_PORT = 22022
FW_USER = '<USER-FIREWALL>'
FW_PASS = r'<SENA-DO-FIREWALL>'  # use r"" se a senha tiver caracteres especiais
# ==================

def teste_manual_v2():
    proxy_client = None
    try:
        print("\n=== 1. CONECTANDO AO PROXY ===")
        proxy_client = paramiko.SSHClient()
        proxy_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        proxy_client.connect(
            hostname=PROXY_IP, port=PROXY_PORT,
            username=PROXY_USER, password=PROXY_PASS,
            look_for_keys=False, allow_agent=False, timeout=30
        )
        
        transport = proxy_client.get_transport()
        transport.set_keepalive(30)
        
        print("=== 2. ABRINDO TUNEL ===")
        dest_addr = (FW_IP, FW_PORT)
        local_addr = ('127.0.0.1', 0)
        channel = transport.open_channel("direct-tcpip", dest_addr, local_addr)
        time.sleep(5)

        print("\n=== 3. CONECTANDO COMO 'TERMINAL SERVER' (Bypass de Scripts) ===")
        # TRUQUE: Usamos 'terminal_server' para o Netmiko não rodar 
        # comandos automáticos que travam (como get system status)
        device = {
            'device_type': 'terminal_server', 
            'host': FW_IP,
            'username': FW_USER,
            'password': FW_PASS,
            'port': FW_PORT,
            'sock': channel,
            
            # Fator 2 deve ser suficiente agora que não rodamos scripts pesados no login
            'global_delay_factor': 2, 
            'timeout': 100,
            'session_log': 'teste_manual_v2.log'
        }

        net_connect = ConnectHandler(**device)
        print("\n>>> CONECTADO! Prompt encontrado: " + net_connect.find_prompt())

        print("\n=== 4. PREPARANDO TERMINAL MANUALMENTE ===")
        # Como usamos terminal_server, precisamos desativar paginação na mão
        cmds = [
            "config system console",
            "set output standard",
            "end"
        ]
        for cmd in cmds:
            print(f"Enviando: {cmd}")
            net_connect.send_command(cmd, expect_string=r"#")
        
        print("\n=== 5. BAIXANDO CONFIGURAÇÃO ===")
        # Acelera para o download
        net_connect.global_delay_factor = 1
        
        # cmd_verify=False: Não espera ver o comando repetido na tela.
        output = net_connect.send_command("show full-configuration", read_timeout=600, cmd_verify=False)
        
        print(f"\n>>> SUCESSO! Bytes baixados: {len(output)}")
        print("Final do arquivo:")
        print(output[-200:]) # Mostra os ultimos 200 caracteres

        net_connect.disconnect()

    except Exception as e:
        print(f"\nERRO: {e}")
        import traceback
        traceback.print_exc()
    finally:
        if proxy_client: proxy_client.close()

if __name__ == "__main__":
    teste_manual_v2()
