import os
import hmac
import json
import datetime
import time
import logging
import sys
import paramiko
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, render_template, request, redirect, url_for, jsonify, Response
from flask_sqlalchemy import SQLAlchemy
from netmiko import ConnectHandler
from werkzeug.security import check_password_hash
from git import Repo
from apscheduler.schedulers.background import BackgroundScheduler

# --- CONFIGURAÇÃO DE LOGS ---
logging.basicConfig(
    stream=sys.stdout,
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger()

# --- CONFIGURAÇÃO APP ---
app = Flask(__name__)
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'firewalls.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

BACKUP_DIR = os.path.join(BASE_DIR, 'backups')
if not os.path.exists(BACKUP_DIR):
    os.makedirs(BACKUP_DIR)
    try:
        Repo.init(BACKUP_DIR)
    except:
        pass

executor = ThreadPoolExecutor(max_workers=3)

# --- MODELOS ---
class GlobalSettings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    default_user = db.Column(db.String(50))
    default_password = db.Column(db.String(50))

class Group(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)

class Proxy(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True)
    ip = db.Column(db.String(50))
    user = db.Column(db.String(50))
    password = db.Column(db.String(50))
    port = db.Column(db.Integer, default=22)

class Firewall(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), nullable=False)
    ip = db.Column(db.String(50), nullable=False)
    port = db.Column(db.Integer, default=22)
    group_id = db.Column(db.Integer, db.ForeignKey('group.id'), nullable=False)
    group = db.relationship('Group', backref='firewalls')
    custom_user = db.Column(db.String(50), nullable=True)
    custom_password = db.Column(db.String(50), nullable=True)
    proxy_id = db.Column(db.Integer, db.ForeignKey('proxy.id'), nullable=True)
    proxy = db.relationship('Proxy', backref='firewalls')
    last_status = db.Column(db.String(20), default='Pending')
    last_update = db.Column(db.DateTime, nullable=True)
    last_message = db.Column(db.String(500), default='')

# --- FUNÇÕES ---
def get_creds(fw):
    with app.app_context():
        settings = db.session.get(GlobalSettings, 1)
        if not settings:
             settings = GlobalSettings.query.first()
        user = fw.custom_user if fw.custom_user else (settings.default_user if settings else 'admin')
        password = fw.custom_password if fw.custom_password else (settings.default_password if settings else '')
        return user, password

def save_to_git(filename, content, fw_name):
    filepath = os.path.join(BACKUP_DIR, filename)
    curr_content = ""
    if os.path.exists(filepath):
        with open(filepath, 'r') as f:
            curr_content = f.read()
    if curr_content.strip() != content.strip():
        with open(filepath, 'w') as f:
            f.write(content)
        repo = Repo(BACKUP_DIR)
        repo.index.add([filename])
        repo.index.commit(f"Update {fw_name} - {datetime.datetime.now()}")
        return True
    return False

def perform_backup(fw_id):
    with app.app_context():
        fw = db.session.get(Firewall, fw_id)
        if not fw: return

        logger.info(f"INICIANDO BACKUP: {fw.name} ({fw.ip}:{fw.port})")
        fw.last_status = 'Running'
        db.session.commit()

        user, password = get_creds(fw)
        
        # --- CONFIGURAÇÃO DE CONEXÃO ---
        device_base = {
            'device_type': 'fortinet',
            'host': fw.ip,
            'username': user,
            'password': password,
            'port': fw.port,
            
            # FATOR 4: O ponto ideal. (2 falha login, 5 falha conexão)
            'global_delay_factor': 4, 
            'fast_cli': False,          
            
            # Timeouts de segurança
            'timeout': 120,
            'conn_timeout': 120,
            'banner_timeout': 120,
            'auth_timeout': 120,
            
            'global_cmd_verify': False,
            
            'session_log': os.path.join(BASE_DIR, f'debug_{fw.name}.log')
        }

        max_retries = 3
        success = False
        error_msg = ""
        READ_TIMEOUT_SECONDS = 600 
        proxy_client = None

        for attempt in range(1, max_retries + 1):
            try:
                logger.info(f"Tentativa {attempt} para {fw.name}...")
                config_txt = ""
                
                if fw.proxy:
                    proxy_client = paramiko.SSHClient()
                    proxy_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                    logger.info(f"Conectando ao Proxy {fw.proxy.name}...")
                    
                    proxy_client.connect(
                        hostname=fw.proxy.ip, port=fw.proxy.port,
                        username=fw.proxy.user, password=fw.proxy.password,
                        look_for_keys=False, allow_agent=False, timeout=30
                    )
                    
                    transport = proxy_client.get_transport()
                    transport.set_keepalive(30)
                    
                    dest_addr = (fw.ip, fw.port)
                    local_addr = ('127.0.0.1', 0)
                    channel = transport.open_channel("direct-tcpip", dest_addr, local_addr)
                    
                    time.sleep(5) 
                    
                    device_proxy = device_base.copy()
                    device_proxy['sock'] = channel 
                    net_connect = ConnectHandler(**device_proxy)
                else:
                    net_connect = ConnectHandler(**device_base)

                # =======================================================
                # ACELERAR APÓS O LOGIN
                # =======================================================
                # Login feito com fator 4 (passou do Virtual Domain). 
                # Agora muda para 1 para o backup.
                net_connect.global_delay_factor = 1
                # =======================================================

                # Envia um ENTER para garantir que estamos num prompt limpo
                net_connect.write_channel("\n")
                time.sleep(2) # Dá tempo do prompt aparecer após o enter
                
                # Desativa paginação
                net_connect.send_command("config system console", expect_string=r"#")
                net_connect.send_command("set output standard", expect_string=r"#")
                net_connect.send_command("end", expect_string=r"#")

                logger.info(f"Baixando configuração de {fw.name}...")
                config_txt = net_connect.send_command("show full-configuration", read_timeout=READ_TIMEOUT_SECONDS)
                
                net_connect.disconnect()
                if proxy_client:
                    try: proxy_client.close()
                    except: pass

                if len(config_txt) < 50: raise Exception("Backup vazio/curto")
                filename = f"{fw.name}_{fw.ip}.conf"
                changed = save_to_git(filename, config_txt, fw.name)
                fw.last_status = 'Success'
                fw.last_message = 'Backup updated' if changed else 'No changes'
                fw.last_update = datetime.datetime.now()
                success = True
                logger.info(f"SUCESSO: {fw.name}")
                break 
            except Exception as e:
                error_msg = str(e)
                logger.error(f"FALHA {fw.name} Tentativa {attempt}: {e}")
                if proxy_client:
                    try: proxy_client.close()
                    except: pass
                time.sleep(5) 

        if not success:
            fw.last_status = 'Fail'
            fw.last_message = f"Error: {error_msg[:200]}"
            logger.error(f"FALHA FINAL {fw.name}: {error_msg}")
        db.session.commit()

def run_all_backups():
    with app.app_context():
        logger.info("Iniciando rotina de backup agendado")
        fws = Firewall.query.all()
        for fw in fws:
            executor.submit(perform_backup, fw.id)

# --- ACESSO ---
# Definidos em /etc/fortibackup.env (ver docs/DEPLOY.md)
WEB_USER = os.environ.get('FORTIBACKUP_USER', '')
WEB_PASSWORD_HASH = os.environ.get('FORTIBACKUP_PASSWORD_HASH', '')
INFO_TOKEN = os.environ.get('FORTIBACKUP_INFO_TOKEN', '')

@app.before_request
def require_login():
    # Sem login configurado a web fica bloqueada; os backups agendados continuam.
    if not WEB_USER or not WEB_PASSWORD_HASH:
        return Response('Acesso bloqueado: configure o login em /etc/fortibackup.env\n', 503, mimetype='text/plain')
    # Token somente para o monitoramento, sem acesso ao restante do sistema
    if request.endpoint == 'api_info' and INFO_TOKEN:
        token = request.headers.get('X-API-Token', '')
        if hmac.compare_digest(token.encode(), INFO_TOKEN.encode()):
            return None
    auth = request.authorization
    if auth and auth.type == 'basic':
        user_ok = hmac.compare_digest((auth.username or '').encode(), WEB_USER.encode())
        pass_ok = check_password_hash(WEB_PASSWORD_HASH, auth.password or '')
        if user_ok and pass_ok:
            return None
        logger.warning(f"Login recusado de {request.remote_addr}")
    return Response('Login necessario\n', 401, {'WWW-Authenticate': 'Basic realm="FortiBackup", charset="UTF-8"'}, mimetype='text/plain')

# --- ROTAS ---

@app.route('/')
def index():
    firewalls = Firewall.query.join(Group).order_by(Group.name, Firewall.name).all()
    proxies = Proxy.query.all()
    groups = Group.query.all()
    settings = GlobalSettings.query.first()
    return render_template('index.html', firewalls=firewalls, proxies=proxies, groups=groups, settings=settings)

@app.route('/add_fw', methods=['POST'])
def add_fw():
    data = request.form
    proxy_id = int(data['proxy_id']) if data.get('proxy_id') != 'None' else None
    port_val = int(data['port']) if data.get('port') else 22

    new_fw = Firewall(
        name=data['name'], group_id=int(data['group_id']), ip=data['ip'], port=port_val,
        proxy_id=proxy_id, custom_user=data.get('custom_user'), custom_password=data.get('custom_password')
    )
    db.session.add(new_fw)
    db.session.commit()
    logger.info(f"Novo FW {new_fw.name} cadastrado. Iniciando backup...")
    executor.submit(perform_backup, new_fw.id)
    return redirect(url_for('index', _anchor='firewalls'))

@app.route('/edit_fw', methods=['POST'])
def edit_fw():
    data = request.form
    fw = db.session.get(Firewall, int(data['fw_id']))
    if fw:
        fw.name = data['name']
        fw.group_id = int(data['group_id'])
        fw.ip = data['ip']
        fw.port = int(data['port']) if data.get('port') else 22
        pid = data.get('proxy_id')
        fw.proxy_id = int(pid) if pid and pid != 'None' else None
        if data.get('custom_user'): fw.custom_user = data['custom_user']
        if data.get('custom_password'): fw.custom_password = data['custom_password']
        db.session.commit()
    return redirect(url_for('index', _anchor='firewalls'))

@app.route('/delete_fw/<int:fw_id>')
def delete_fw(fw_id):
    fw = db.session.get(Firewall, fw_id)
    if fw:
        db.session.delete(fw)
        db.session.commit()
        logger.info(f"Firewall removido: {fw.name}")
    return redirect(url_for('index', _anchor='firewalls'))

@app.route('/add_group', methods=['POST'])
def add_group():
    name = request.form.get('name')
    if name:
        if not Group.query.filter_by(name=name).first():
            db.session.add(Group(name=name))
            db.session.commit()
        else:
            logger.warning(f"Grupo duplicado ignorado: {name}")
    return redirect(url_for('index', _anchor='groups'))

@app.route('/edit_group', methods=['POST'])
def edit_group():
    group = db.session.get(Group, int(request.form['group_id']))
    if group:
        group.name = request.form['name']
        db.session.commit()
    return redirect(url_for('index', _anchor='groups'))

@app.route('/delete_group/<int:group_id>')
def delete_group(group_id):
    group = db.session.get(Group, group_id)
    default_group = Group.query.filter_by(name='Default').first()
    if group and default_group and group.id != default_group.id:
        orphans = Firewall.query.filter_by(group_id=group.id).all()
        for fw in orphans:
            fw.group_id = default_group.id
        db.session.delete(group)
        db.session.commit()
    return redirect(url_for('index', _anchor='groups'))

@app.route('/add_proxy', methods=['POST'])
def add_proxy():
    data = request.form
    if not Proxy.query.filter_by(name=data['name']).first():
        db.session.add(Proxy(name=data['name'], ip=data['ip'], user=data['user'], password=data['password']))
        db.session.commit()
    else:
        logger.warning(f"Proxy duplicado ignorado: {data['name']}")
    return redirect(url_for('index', _anchor='proxies'))

@app.route('/edit_proxy', methods=['POST'])
def edit_proxy():
    data = request.form
    proxy = db.session.get(Proxy, int(data['proxy_id']))
    if proxy:
        proxy.name = data['name']
        proxy.ip = data['ip']
        proxy.user = data['user']
        if data.get('password'): proxy.password = data['password']
        db.session.commit()
    return redirect(url_for('index', _anchor='proxies'))

@app.route('/delete_proxy/<int:proxy_id>')
def delete_proxy(proxy_id):
    proxy = db.session.get(Proxy, proxy_id)
    if proxy:
        users = Firewall.query.filter_by(proxy_id=proxy.id).all()
        for fw in users:
            fw.proxy_id = None
        db.session.delete(proxy)
        db.session.commit()
    return redirect(url_for('index', _anchor='proxies'))

@app.route('/update_settings', methods=['POST'])
def update_settings():
    settings = GlobalSettings.query.first()
    if not settings: settings = GlobalSettings()
    settings.default_user = request.form['default_user']
    # Em branco = manter a senha atual (ela nunca é enviada ao navegador)
    if request.form.get('default_password'): settings.default_password = request.form['default_password']
    db.session.add(settings)
    db.session.commit()
    return redirect(url_for('index'))

@app.route('/backup_now/<int:fw_id>')
def backup_now(fw_id):
    executor.submit(perform_backup, fw_id)
    return redirect(url_for('index', _anchor='firewalls'))

@app.route('/backup_all')
def backup_all_route():
    run_all_backups()
    return redirect(url_for('index', _anchor='firewalls'))

@app.route('/versions/<int:fw_id>')
def versions(fw_id):
    fw = db.session.get(Firewall, fw_id)
    filename = f"{fw.name}_{fw.ip}.conf"
    repo = Repo(BACKUP_DIR)
    history = []
    try:
        commits = list(repo.iter_commits(paths=filename))
        for c in commits:
            history.append({
                'date': datetime.datetime.fromtimestamp(c.committed_date).strftime('%Y-%m-%d %H:%M:%S'),
                'msg': c.message, 'hash': c.hexsha
            })
    except: pass
    return render_template('versions.html', history=history, fw=fw)

@app.route('/view_file/<int:fw_id>/<commit_hash>')
def view_file(fw_id, commit_hash):
    fw = db.session.get(Firewall, fw_id)
    filename = f"{fw.name}_{fw.ip}.conf"
    try:
        repo = Repo(BACKUP_DIR)
        return Response(repo.git.show(f"{commit_hash}:{filename}"), mimetype='text/plain')
    except Exception as e: return f"Erro: {e}"

@app.route('/download_file/<int:fw_id>/<commit_hash>')
def download_file(fw_id, commit_hash):
    fw = db.session.get(Firewall, fw_id)
    filename = f"{fw.name}_{fw.ip}.conf"
    try:
        repo = Repo(BACKUP_DIR)
        content = repo.git.show(f"{commit_hash}:{filename}")
        download_name = f"{fw.name}_{commit_hash[:7]}.conf"
        return Response(content, mimetype="text/plain", headers={"Content-disposition": f"attachment; filename={download_name}"})
    except Exception as e: return f"Erro: {e}"

@app.route('/info')
def api_info():
    fws = Firewall.query.all()
    results = [{'host': fw.name, 'group': fw.group.name if fw.group else 'N/A', 'ip': fw.ip, 'status': fw.last_status, 
                'last_update': fw.last_update.strftime("%Y-%m-%d %H:%M:%S") if fw.last_update else "Never", 
                'message': fw.last_message} for fw in fws]
    return jsonify(results)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
        if not Group.query.first():
            db.session.add(Group(name='Default'))
            db.session.commit()
        if not GlobalSettings.query.first():
            db.session.add(GlobalSettings(default_user='admin', default_password='password'))
            db.session.commit()
    scheduler = BackgroundScheduler()
    scheduler.add_job(func=run_all_backups, trigger="interval", hours=24)
    scheduler.start()
    try: app.run(host='0.0.0.0', port=5000, use_reloader=False)
    except (KeyboardInterrupt, SystemExit): scheduler.shutdown()
